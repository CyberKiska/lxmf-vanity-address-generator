// usage: host <setup.bin> <walk.metal> <seconds> <G> [both|ec|hash]
import Foundation
import Metal

let a = CommandLine.arguments
let seconds = Double(a[3])!, g = Int(a[4])!
let words: [UInt32] = try Data(contentsOf: URL(fileURLWithPath: a[1])).withUnsafeBytes { Array($0.bindMemory(to: UInt32.self)) }
let nParams = 114, T = Int(words[0])
let dev = MTLCreateSystemDefaultDevice()!
let opts = MTLCompileOptions()
opts.preprocessorMacros = ["G": NSNumber(value: g)]
let lib = try dev.makeLibrary(source: String(contentsOfFile: a[2], encoding: .utf8), options: opts)
let pso = try dev.makeComputePipelineState(function: lib.makeFunction(name: "walk")!)
let params = dev.makeBuffer(bytes: Array(words[0..<nParams]), length: nParams * 4)!
let states = dev.makeBuffer(bytes: Array(words[nParams...]), length: T * 160, options: .storageModeShared)!
let hits = dev.makeBuffer(length: 4 * (1 + 3 * 4096), options: .storageModeShared)!
memset(hits.contents(), 0, hits.length)
let dbg = dev.makeBuffer(length: 4 * 32, options: .storageModeShared)!
let queue = dev.makeCommandQueue()!
let hashFn = lib.makeFunction(name: "hash")
let hpso = try hashFn.map { try dev.makeComputePipelineState(function: $0) }
let ubuf = dev.makeBuffer(length: max(4, T * g * 32), options: .storageModePrivate)!
let mode = a.count > 5 ? a[5] : "both"  // both | ec | hash (timing of one stage)
let tg = min(pso.maxTotalThreadsPerThreadgroup, 256)
print("device=\(dev.name) T=\(T) G=\(g) threadgroup=\(tg) simd=\(pso.threadExecutionWidth) maxTG=\(pso.maxTotalThreadsPerThreadgroup)")

var launch: UInt32 = 0
var gpuTime = 0.0
var last: MTLCommandBuffer? = nil
let t0 = Date()
while Date().timeIntervalSince(t0) < seconds {
    let cb = queue.makeCommandBuffer()!
    for _ in 0..<4 {  // sequential dispatches: each continues the previous walk state
        let enc = cb.makeComputeCommandEncoder()!
        enc.setBuffer(ubuf, offset: 0, index: 5)
        enc.setComputePipelineState(pso)
        enc.setBuffer(states, offset: 0, index: 0)
        enc.setBuffer(params, offset: 0, index: 1)
        enc.setBuffer(hits, offset: 0, index: 2)
        enc.setBuffer(dbg, offset: 0, index: 3)
        var l = launch
        enc.setBytes(&l, length: 4, index: 4)
        if mode != "hash" { enc.dispatchThreads(MTLSize(width: T, height: 1, depth: 1), threadsPerThreadgroup: MTLSize(width: tg, height: 1, depth: 1)) }
        if let hp = hpso, mode != "ec" {
            enc.setComputePipelineState(hp)
            enc.memoryBarrier(scope: .buffers)
            enc.dispatchThreads(MTLSize(width: T * g, height: 1, depth: 1), threadsPerThreadgroup: MTLSize(width: min(hp.maxTotalThreadsPerThreadgroup, 256), height: 1, depth: 1))
        }
        enc.endEncoding()
        launch += 1
    }
    cb.addCompletedHandler { cb in gpuTime += cb.gpuEndTime - cb.gpuStartTime }
    cb.commit()
    last?.waitUntilCompleted()
    last = cb
}
last?.waitUntilCompleted()
let wall = Date().timeIntervalSince(t0)
let total = Double(T) * Double(g) * Double(launch)
print(String(format: "launches=%d candidates=%.0f wall=%.2fs rate=%.1fM/s (gpu-busy %.2fs -> %.1fM/s)", launch, total, wall, total / wall / 1e6, gpuTime, total / gpuTime / 1e6))
let d = dbg.contents().bindMemory(to: UInt32.self, capacity: 32)
for t in 0..<4 { print("dbg \(t) " + (0..<8).map { String(format: "%08x", d[t * 8 + $0]) }.joined(separator: " ")) }
let h = hits.contents().bindMemory(to: UInt32.self, capacity: 1 + 3 * 4096)
print("hitcount \(h[0])")
for i in 0..<min(Int(h[0]), 4096) { print("hit \(h[1 + 3 * i]) \(h[2 + 3 * i]) \(h[3 + 3 * i])") }
