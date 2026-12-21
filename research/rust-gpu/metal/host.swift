// Public benchmark fixtures only. Usage: host setup.bin walk.metal seconds G [both|ec|hash]
import CryptoKit
import Foundation
import Metal

private let parameterBytes = 114 * 4
private let stateBytesPerLane = 40 * 4
private let hitLimit = 4096
private let maxLanes = 32768
private let publicTag = Data("LXMFPUB1".utf8)
private let pinsDigest = "a36b7da3bbe002480b7cb0080baf6fae95a8410d0deebc5053aebbaf763c27f8"

struct Failure: Error {
    let message: String
    let retryable: Bool
    init(_ message: String, retryable: Bool = false) {
        self.message = message
        self.retryable = retryable
    }
}

enum Stage: String { case both, ec, hash }

func boundedFile(_ path: String, limit: Int) throws -> Data {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { throw Failure("cannot open setup") }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? file.close() }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
          info.st_size > 0, info.st_size <= limit,
          let data = try file.read(upToCount: Int(info.st_size) + 1),
          data.count == info.st_size else {
        throw Failure("expected a bounded public fixture file")
    }
    return data
}

func readSetup(_ path: String) throws -> (Data, Int) {
    let maxSize = parameterBytes + maxLanes * stateBytesPerLane + publicTag.count
    let data = try boundedFile(path, limit: maxSize)
    guard data.count > parameterBytes, data.suffix(publicTag.count) == publicTag else {
        throw Failure("expected a bounded public fixture from host.py setup")
    }
    let lanes = data.withUnsafeBytes { Int(UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self))) }
    guard (1...maxLanes).contains(lanes),
          data.count == parameterBytes + stateBytesPerLane * lanes + publicTag.count else {
        throw Failure("invalid setup length or lane count")
    }
    return (data, lanes)
}

func hexDigest(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

// The file tag is a layout marker only. Pin every uploaded key, point, step
// and constant independently of the setup writer, before touching the device.
func checkPublicSetup(_ data: Data, shader: String, singleVector: Bool) throws {
    let path = URL(fileURLWithPath: shader).deletingLastPathComponent()
        .appendingPathComponent("public-fixtures.sha256").path
    let catalog = try boundedFile(path, limit: 16384)
    guard hexDigest(catalog) == pinsDigest else { throw Failure("invalid fixture catalog") }
    let pins = String(decoding: catalog, as: UTF8.self).split(separator: "\n")
    if singleVector && pins.contains(Substring("audit " + hexDigest(data))) { return }
    // Only the golden fixture may use a variable public prefix and suffix.
    // Each hex digit is either fully specified or completely masked out.
    let material = data.prefix(4) + data.dropFirst(36)
    guard pins.contains(Substring("golden " + hexDigest(material))) else {
        throw Failure("unapproved public fixture")
    }
    var mask = ""
    for offset in stride(from: 4, to: 20, by: 4) {
        for i in (offset..<(offset + 4)).reversed() {
            let byte = data[i]
            guard data[i + 16] & ~byte == 0 else { throw Failure("invalid public comparison") }
            mask += String(format: "%02x", byte)
        }
    }
    guard mask.contains("f"), mask.range(of: "^f*0*f*$", options: .regularExpression) != nil else {
        throw Failure("invalid public comparison")
    }
}

struct Completion {
    let signal = DispatchSemaphore(value: 0)
    let deadline: DispatchTime

    init(deadline: DispatchTime = .now() + .seconds(10)) { self.deadline = deadline }

    func wait(status: @autoclosure () -> MTLCommandBufferStatus,
              error: @autoclosure () -> Error?) throws {
        guard signal.wait(timeout: deadline) == .success, DispatchTime.now() <= deadline else {
            throw Failure("Metal completion timed out, discarding the run", retryable: true)
        }
        let state = status(), failure = error()
        guard state == .completed && failure == nil else {
            var retryable = false
            if state == .error, let issue = failure as? MTLCommandBufferError {
                retryable = issue.code == .timeout
                if #unavailable(macOS 27) {
                    retryable = retryable || issue.code == .deviceRemoved
                }
            }
            throw Failure("Metal command failed, discarding the run", retryable: retryable)
        }
    }
}

struct Submission {
    private let buffer: MTLCommandBuffer
    private let completion = Completion()

    init(_ buffer: MTLCommandBuffer) {
        self.buffer = buffer
        // Register before commit. A late callback owns only its semaphore,
        // never mutable state or a pointer into a discarded run.
        let signal = completion.signal
        buffer.addCompletedHandler { _ in signal.signal() }
        buffer.commit()
    }

    func finish() throws -> Double {
        try completion.wait(status: buffer.status, error: buffer.error)
        return buffer.gpuEndTime - buffer.gpuStartTime
    }
}

func checkProgress(_ progress: MTLBuffer, lanes: Int, launches: Int) throws {
    let counts = progress.contents().bindMemory(to: UInt32.self, capacity: lanes)
    guard launches < Int(UInt32.max), (0..<lanes).allSatisfy({ counts[$0] == UInt32(launches) }) else {
        throw Failure("invalid or incomplete Metal batch, discarding the run")
    }
}

func report(_ hits: MTLBuffer, _ debug: MTLBuffer, _ launches: Int, _ lanes: Int,
            _ batch: Int, _ digest: String) throws {
    let h = hits.contents().bindMemory(to: UInt32.self, capacity: 1 + 3 * hitLimit)
    let count = Int(h[0])
    guard count <= hitLimit else { throw Failure("hit buffer overflow, discarding the run") }
    var seen = Set<Int>()
    for i in 0..<count {
        let t = Int(h[1 + 3 * i]), l = Int(h[2 + 3 * i]), j = Int(h[3 + 3 * i])
        guard t < lanes, l < launches, j < batch,
              seen.insert((l * batch + j) * lanes + t).inserted else {
            throw Failure("invalid or duplicate GPU result")
        }
    }
    let d = debug.contents().bindMemory(to: UInt32.self, capacity: 32)
    print("launches=\(launches) candidates=\(lanes * batch * launches) T=\(lanes) G=\(batch) setup=\(digest)")
    for t in 0..<min(lanes, 4) {
        print("dbg \(t) " + (0..<8).map { String(format: "%08x", d[t * 8 + $0]) }.joined(separator: " "))
    }
    print("hitcount \(count)")
    for i in 0..<count { print("hit \(h[1 + 3 * i]) \(h[2 + 3 * i]) \(h[3 + 3 * i])") }
}

func run(_ a: [String]) throws {
    let audit = a.count == 5 && a[3] == "audit"
    guard (5...6).contains(a.count), let seconds = Double(audit ? "1" : a[3]), seconds.isFinite, seconds > 0,
          let batch = Int(a[4]), (1...128).contains(batch),
          let stage = Stage(rawValue: a.count == 6 ? a[5] : "both") else {
        throw Failure("usage: host setup.bin walk.metal seconds G [both|ec|hash] or host setup.bin walk.metal audit G")
    }
    let (data, lanes) = try readSetup(a[1])
    if audit {
        switch (lanes, batch) {
        case (1, 1), (33, 8), (4, 128): break
        default: throw Failure("unknown audit fixture geometry")
        }
    }
    try checkPublicSetup(data, shader: a[2], singleVector: audit && lanes == 1)
    let digest = hexDigest(data)
    // With the checked dimensions, all shader word indices fit in UInt32.
    let slots = lanes * batch
    let stateBytes = lanes * stateBytesPerLane
    let publicKeyBytes = slots * 32
    guard let device = MTLCreateSystemDefaultDevice() else { throw Failure("no Metal device") }
    guard max(stateBytes, publicKeyBytes, (1 + 3 * hitLimit) * 4) <= device.maxBufferLength else {
        throw Failure("fixture exceeds the Metal buffer limit")
    }
    let options = MTLCompileOptions()
    options.preprocessorMacros = ["G": NSNumber(value: batch)]
    let source = try String(contentsOfFile: a[2], encoding: .utf8)
    let library = try device.makeLibrary(source: source, options: options)
    guard let walk = library.makeFunction(name: "walk"), let hash = library.makeFunction(name: "hash") else {
        throw Failure("missing Metal kernels")
    }
    let curve = try device.makeComputePipelineState(function: walk)
    let hashing = try device.makeComputePipelineState(function: hash)
    guard let params = device.makeBuffer(length: parameterBytes, options: .storageModeShared),
          let states = device.makeBuffer(length: stateBytes, options: .storageModeShared),
          let hits = device.makeBuffer(length: 4 * (1 + 3 * hitLimit), options: .storageModeShared),
          let debug = device.makeBuffer(length: 4 * 32, options: .storageModeShared),
          let progress = device.makeBuffer(length: 4 * lanes, options: .storageModeShared),
          let keys = device.makeBuffer(length: publicKeyBytes, options: .storageModePrivate),
          let queue = device.makeCommandQueue() else { throw Failure("Metal allocation failed") }
    // Copy the two checked ranges once. The trailing public format tag stays on the CPU.
    data.copyBytes(to: UnsafeMutableRawBufferPointer(start: params.contents(), count: parameterBytes),
                   from: 0..<parameterBytes)
    data.copyBytes(to: UnsafeMutableRawBufferPointer(start: states.contents(), count: stateBytes),
                   from: parameterBytes..<(parameterBytes + stateBytes))
    memset(hits.contents(), 0, hits.length)
    memset(debug.contents(), 0, debug.length)
    memset(progress.contents(), 0, progress.length)
    // Only fixed public tests copy the private-storage buffer back. Preserve the
    // same buffer bindings and pipeline as the benchmark, including the barrier.
    var readback: MTLBuffer?
    var snapshots = [String]()
    if audit {
        readback = device.makeBuffer(length: publicKeyBytes, options: .storageModeShared)
        guard readback != nil else { throw Failure("cannot allocate test readback") }
    }
    if stage == .hash {
        // Stage-only timing uses a defined synthetic buffer. It cannot produce a verified report.
        guard let cb = queue.makeCommandBuffer(), let blit = cb.makeBlitCommandEncoder() else {
            throw Failure("cannot initialize synthetic input")
        }
        blit.fill(buffer: keys, range: 0..<keys.length, value: 0)
        blit.endEncoding()
        _ = try Submission(cb).finish()
    }

    func group(_ p: MTLComputePipelineState) -> MTLSize {
        MTLSize(width: min(p.maxTotalThreadsPerThreadgroup, 256), height: 1, depth: 1)
    }
    var launches = 0
    var gpuTime = 0.0
    var previous: Submission?
    let start = DispatchTime.now().uptimeNanoseconds
    func elapsed() -> Double { Double(DispatchTime.now().uptimeNanoseconds - start) / 1e9 }
    let dispatches = audit ? 1 : 4
    repeat {
        // Even if every slot increments the atomic counter, it must never wrap.
        guard launches + dispatches <= Int(UInt32.max) / slots else {
            throw Failure("run exceeds the 32-bit counter budget")
        }
        guard let cb = queue.makeCommandBuffer() else { throw Failure("no command buffer") }
        for _ in 0..<dispatches {
            guard let enc = cb.makeComputeCommandEncoder() else { throw Failure("no command encoder") }
            enc.setBuffer(states, offset: 0, index: 0)
            enc.setBuffer(params, offset: 0, index: 1)
            enc.setBuffer(hits, offset: 0, index: 2)
            enc.setBuffer(debug, offset: 0, index: 3)
            var launch = UInt32(launches)
            enc.setBytes(&launch, length: 4, index: 4)
            enc.setBuffer(keys, offset: 0, index: 5)
            enc.setBuffer(progress, offset: 0, index: 6)
            if stage != .hash {
                enc.setComputePipelineState(curve)
                enc.dispatchThreads(MTLSize(width: lanes, height: 1, depth: 1),
                                    threadsPerThreadgroup: group(curve))
            }
            if stage != .ec {
                enc.setComputePipelineState(hashing)
                if stage == .both { enc.memoryBarrier(scope: .buffers) }
                enc.dispatchThreads(MTLSize(width: slots, height: 1, depth: 1),
                                    threadsPerThreadgroup: group(hashing))
            }
            enc.endEncoding()
            launches += 1
        }
        if let readback {
            guard let blit = cb.makeBlitCommandEncoder() else { throw Failure("cannot encode test readback") }
            blit.copy(from: keys, sourceOffset: 0, to: readback, destinationOffset: 0, size: publicKeyBytes)
            blit.endEncoding()
            _ = try Submission(cb).finish()
            try checkProgress(progress, lanes: lanes, launches: launches)
            snapshots.append(hexDigest(Data(bytes: readback.contents(), count: publicKeyBytes)))
        } else {
            let submitted = Submission(cb)
            if let previous { gpuTime += try previous.finish() }
            previous = submitted
        }
    } while audit ? launches < (lanes == 1 ? 1 : 2) : elapsed() < seconds
    if let previous { gpuTime += try previous.finish() }
    let wall = elapsed()
    // Read shared progress only after all writers have completed.
    if !audit && stage != .hash { try checkProgress(progress, lanes: lanes, launches: launches) }
    if stage == .both {
        try report(hits, debug, launches, lanes, batch, digest)
    }
    if audit {
        for (i, digest) in snapshots.enumerated() { print("snapshot \(i) \(digest)") }
        return
    }
    let timing = "device=\(device.name) stage=\(stage.rawValue) slots=\(slots * launches) "
        + "simd=\(curve.threadExecutionWidth)/\(hashing.threadExecutionWidth) "
        + String(format: "wall=%.6fs gpu-busy=%.6fs rate=%.2fM slots/s\n",
                 wall, gpuTime, Double(slots * launches) / wall / 1e6)
    FileHandle.standardError.write(Data(timing.utf8))
}

#if TEST_COMPLETION
// Offline executable. No Metal device or synthetic driver fault is required.
func expectFailure(_ completion: Completion, _ status: MTLCommandBufferStatus,
                   _ error: Error?, retryable: Bool) {
    do {
        try completion.wait(status: status, error: error)
        fatalError("failed command accepted")
    } catch let failure as Failure {
        precondition(failure.retryable == retryable)
    } catch { fatalError("unexpected error type") }
}

let expired = Completion(deadline: .now())
expectFailure(expired, .completed, nil, retryable: true)
expired.signal.signal() // A late callback cannot release the next submission.
expectFailure(Completion(deadline: .now()), .completed, nil, retryable: true)
for (status, error, retryable) in [
    (MTLCommandBufferStatus.error, MTLCommandBufferError(.timeout), true),
    (.error, MTLCommandBufferError(.invalidResource), false),
    (.completed, MTLCommandBufferError(.timeout), false),
    (.scheduled, nil, false), (.error, nil, false)
] as [(MTLCommandBufferStatus, Error?, Bool)] {
    let failed = Completion()
    failed.signal.signal()
    expectFailure(failed, status, error, retryable: retryable)
}
let completed = Completion()
completed.signal.signal()
try completed.wait(status: .completed, error: nil)
print("Metal completion checks passed")
#else
do {
    try run(CommandLine.arguments)
} catch {
    let message = (error as? Failure)?.message ?? "setup read or Metal compilation failed"
    FileHandle.standardError.write(Data("Metal benchmark failed: \(message)\n".utf8))
    exit((error as? Failure)?.retryable == true ? EX_TEMPFAIL : 1)
}
#endif
