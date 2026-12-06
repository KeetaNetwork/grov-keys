import Crypto
import Foundation

/// SLH-DSA-SHA2-128s, the stateless hash-based signature of FIPS 205 (parameter set
/// SLH-DSA-SHA2-128s, §11), in pure mode with an empty context: the signature grov's host checks
/// (`slh-dsa = "=0.2.0"` in grov-service and grov-log). Only SHA-256 and HMAC-SHA-256 are used, so
/// its security rests on the hash alone.
///
/// The section numbers below are FIPS 205's. Signing builds each XMSS and FORS tree once and reads
/// the authentication paths from it, which gives the same bytes as the standard's recursive
/// `xmss_node` and `fors_node`.
enum SLHDSA {
  static let n = 16
  static let h = 63
  static let d = 7
  static let hp = 9  // h′, the height of one XMSS tree
  static let a = 12
  static let k = 14
  static let lgw = 4
  static let w = 16
  static let m = 30
  static let len1 = 32
  static let len2 = 3
  static let len = 35

  static let publicKeyBytes = 2 * n
  static let secretKeyBytes = 4 * n
  static let signatureBytes = n + k * (a + 1) * n + d * (len + hp) * n  // 7856

  /// slh_keygen_internal (Algorithm 18): SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root and PK.seed ‖ PK.root.
  static func keyPair(skSeed: [UInt8], skPrf: [UInt8], pkSeed: [UInt8]) -> (secretKey: [UInt8], publicKey: [UInt8]) {
    precondition(skSeed.count == n && skPrf.count == n && pkSeed.count == n)
    let ctx = Context(pkSeed: pkSeed, skSeed: skSeed)
    var adrs = Address()
    adrs.layer = UInt32(d - 1)
    let root = ctx.xmssTree(adrs).root
    return (skSeed + skPrf + pkSeed + root, pkSeed + root)
  }

  /// slh_sign (Algorithm 22) with an empty context: M′ = 0x00 ‖ 0x00 ‖ M. `randomizer` is
  /// opt_rand (n bytes) for a hedged signature, or nil for the deterministic one (opt_rand = PK.seed).
  static func sign(_ message: [UInt8], secretKey sk: [UInt8], randomizer: [UInt8]?) -> [UInt8] {
    precondition(sk.count == secretKeyBytes)
    precondition(randomizer == nil || randomizer!.count == n)
    let skSeed = Array(sk[0..<n]), skPrf = Array(sk[n..<2 * n])
    let pkSeed = Array(sk[2 * n..<3 * n]), pkRoot = Array(sk[3 * n..<4 * n])
    let mPrime = [0, 0] + message

    // slh_sign_internal (Algorithm 19).
    let optRand = randomizer ?? pkSeed
    var mac = HMAC<SHA256>(key: SymmetricKey(data: skPrf))
    mac.update(data: optRand)
    mac.update(data: mPrime)
    let r = Array(Array(mac.finalize()).prefix(n))
    let digest = hMsg(r: r, pkSeed: pkSeed, pkRoot: pkRoot, message: mPrime)
    let md = Array(digest[0..<21])  // ⌈k·a / 8⌉
    let idxTree = toInt(digest[21..<28]) & ((1 << (h - h / d)) - 1)
    let idxLeaf = UInt32(toInt(digest[28..<30]) & ((1 << hp) - 1))

    let ctx = Context(pkSeed: pkSeed, skSeed: skSeed)
    var adrs = Address()
    adrs.tree = idxTree
    adrs.setTypeAndClear(.forsTree)
    adrs.word1 = idxLeaf
    let (forsSig, forsPk) = ctx.forsSign(md, adrs)
    return r + forsSig + ctx.htSign(forsPk, idxTree: idxTree, idxLeaf: idxLeaf)
  }

  /// H_msg (§11.2): MGF1-SHA-256(R ‖ PK.seed ‖ SHA-256(R ‖ PK.seed ‖ PK.root ‖ M), m).
  static func hMsg(r: [UInt8], pkSeed: [UInt8], pkRoot: [UInt8], message: [UInt8]) -> [UInt8] {
    var inner = SHA256()
    inner.update(data: r)
    inner.update(data: pkSeed)
    inner.update(data: pkRoot)
    inner.update(data: message)
    let seed = r + pkSeed + Array(inner.finalize())
    var out = [UInt8]()
    var counter: UInt32 = 0
    while out.count < m {
      var s = SHA256()
      s.update(data: seed)
      s.update(data: bigEndian(counter, 4))
      out += Array(s.finalize())
      counter += 1
    }
    return Array(out.prefix(m))
  }

  /// base_2b (Algorithm 4).
  static func base2b(_ x: [UInt8], _ b: Int, _ outLen: Int) -> [Int] {
    var i = 0, bits = 0, total = 0
    var out = [Int](repeating: 0, count: outLen)
    for o in 0..<outLen {
      while bits < b {
        total = (total << 8) | Int(x[i])
        i += 1
        bits += 8
      }
      bits -= b
      out[o] = (total >> bits) & ((1 << b) - 1)
    }
    return out
  }

  static func toInt<C: Collection>(_ bytes: C) -> UInt64 where C.Element == UInt8 {
    bytes.reduce(0) { $0 << 8 | UInt64($1) }
  }

  static func bigEndian(_ value: UInt64, _ count: Int) -> [UInt8] {
    (0..<count).map { UInt8(truncatingIfNeeded: value >> (8 * UInt64(count - 1 - $0))) }
  }

  static func bigEndian(_ value: UInt32, _ count: Int) -> [UInt8] { bigEndian(UInt64(value), count) }

  // MARK: - Addresses (§4.2, compressed for SHA-2 as §11.2.1)

  enum AddressType: UInt32 {
    case wotsHash = 0, wotsPk = 1, tree = 2, forsTree = 3, forsRoots = 4, wotsPrf = 5, forsPrf = 6
  }

  struct Address {
    var layer: UInt32 = 0
    var tree: UInt64 = 0
    var type: UInt32 = 0
    /// Key pair address.
    var word1: UInt32 = 0
    /// Chain address, or tree height.
    var word2: UInt32 = 0
    /// Hash address, or tree index.
    var word3: UInt32 = 0

    mutating func setTypeAndClear(_ t: AddressType) {
      type = t.rawValue
      word1 = 0
      word2 = 0
      word3 = 0
    }

    /// ADRSc: layer (1 byte) ‖ tree (8) ‖ type (1) ‖ the three words (12), 22 bytes.
    func write(into p: UnsafeMutablePointer<UInt8>) {
      p[0] = UInt8(truncatingIfNeeded: layer)
      for i in 0..<8 { p[1 + i] = UInt8(truncatingIfNeeded: tree >> (56 - 8 * UInt64(i))) }
      p[9] = UInt8(truncatingIfNeeded: type)
      for (j, word) in [word1, word2, word3].enumerated() {
        for i in 0..<4 { p[10 + 4 * j + i] = UInt8(truncatingIfNeeded: word >> (24 - 8 * UInt32(i))) }
      }
    }
  }

  // MARK: - Signing with one key

  /// The tweakable hash F, H, T_l and PRF (§11.2): Trunc_n(SHA-256(PK.seed ‖ 0^48 ‖ ADRSc ‖ input)).
  /// The first block, PK.seed and its padding, is hashed once and copied for every call.
  final class Context {
    let skSeed: [UInt8]
    private let seeded: SHA256
    private var scratch = [UInt8](repeating: 0, count: 22 + SLHDSA.len * SLHDSA.n)

    init(pkSeed: [UInt8], skSeed: [UInt8]) {
      var s = SHA256()
      s.update(data: pkSeed + [UInt8](repeating: 0, count: 64 - SLHDSA.n))
      seeded = s
      self.skSeed = skSeed
    }

    /// Hashes `count` bytes of `input` from `from` under `adrs`, writing n bytes to `out` at `at`.
    func hash(_ adrs: Address, _ input: [UInt8], from: Int = 0, count: Int, into out: inout [UInt8], at: Int) {
      var s = seeded
      scratch.withUnsafeMutableBufferPointer { buf in
        adrs.write(into: buf.baseAddress!)
        input.withUnsafeBufferPointer { src in
          (buf.baseAddress! + 22).update(from: src.baseAddress! + from, count: count)
        }
        s.update(bufferPointer: UnsafeRawBufferPointer(rebasing: UnsafeRawBufferPointer(buf)[0..<(22 + count)]))
      }
      let digest = s.finalize()
      digest.withUnsafeBytes { d in
        out.withUnsafeMutableBufferPointer { o in
          (o.baseAddress! + at).update(from: d.baseAddress!.assumingMemoryBound(to: UInt8.self), count: SLHDSA.n)
        }
      }
    }

    /// PRF(PK.seed, SK.seed, ADRS).
    func prf(_ adrs: Address, into out: inout [UInt8], at: Int) {
      hash(adrs, skSeed, count: SLHDSA.n, into: &out, at: at)
    }

    /// chain (Algorithm 5) on the n bytes of `x` at `at`, in place.
    func chain(_ x: inout [UInt8], at: Int, start: Int, steps: Int, _ adrs: Address) {
      var adrs = adrs
      for j in start..<(start + steps) {
        adrs.word3 = UInt32(j)
        hash(adrs, x, from: at, count: SLHDSA.n, into: &x, at: at)
      }
    }

    /// wots_pkGen (Algorithm 6). `adrs` is of type WOTS_HASH with its key pair address set.
    func wotsPublicKey(_ adrs: Address) -> [UInt8] {
      var tops = [UInt8](repeating: 0, count: SLHDSA.len * SLHDSA.n)
      var sk = adrs
      sk.setTypeAndClear(.wotsPrf)
      sk.word1 = adrs.word1
      var chainAdrs = adrs
      for i in 0..<SLHDSA.len {
        sk.word2 = UInt32(i)
        prf(sk, into: &tops, at: i * SLHDSA.n)
        chainAdrs.word2 = UInt32(i)
        chain(&tops, at: i * SLHDSA.n, start: 0, steps: SLHDSA.w - 1, chainAdrs)
      }
      var pk = adrs
      pk.setTypeAndClear(.wotsPk)
      pk.word1 = adrs.word1
      var out = [UInt8](repeating: 0, count: SLHDSA.n)
      hash(pk, tops, count: tops.count, into: &out, at: 0)
      return out
    }

    /// The WOTS+ message digits with their checksum (Algorithm 7, lines 1-8).
    static func wotsDigits(_ message: [UInt8]) -> [Int] {
      var digits = SLHDSA.base2b(message, SLHDSA.lgw, SLHDSA.len1)
      var csum = digits.reduce(0) { $0 + SLHDSA.w - 1 - $1 }
      csum <<= (8 - (SLHDSA.len2 * SLHDSA.lgw) % 8) % 8
      digits += SLHDSA.base2b(SLHDSA.bigEndian(UInt64(csum), 2), SLHDSA.lgw, SLHDSA.len2)
      return digits
    }

    /// wots_sign (Algorithm 7).
    func wotsSign(_ message: [UInt8], _ adrs: Address) -> [UInt8] {
      let digits = Self.wotsDigits(message)
      var sig = [UInt8](repeating: 0, count: SLHDSA.len * SLHDSA.n)
      var sk = adrs
      sk.setTypeAndClear(.wotsPrf)
      sk.word1 = adrs.word1
      var chainAdrs = adrs
      for i in 0..<SLHDSA.len {
        sk.word2 = UInt32(i)
        prf(sk, into: &sig, at: i * SLHDSA.n)
        chainAdrs.word2 = UInt32(i)
        chain(&sig, at: i * SLHDSA.n, start: 0, steps: digits[i], chainAdrs)
      }
      return sig
    }

    /// One XMSS tree (§6) for the layer and tree in `adrs`: every level, leaves first, each node
    /// as n bytes in one array.
    func xmssTree(_ base: Address) -> (levels: [[UInt8]], root: [UInt8]) {
      let leaves = 1 << SLHDSA.hp
      var level = [UInt8](repeating: 0, count: leaves * SLHDSA.n)
      for i in 0..<leaves {
        var adrs = base
        adrs.setTypeAndClear(.wotsHash)
        adrs.word1 = UInt32(i)
        let leaf = wotsPublicKey(adrs)
        level.replaceSubrange(i * SLHDSA.n..<(i + 1) * SLHDSA.n, with: leaf)
      }
      var levels = [level]
      for z in 1...SLHDSA.hp {
        let below = levels[z - 1]
        var above = [UInt8](repeating: 0, count: (leaves >> z) * SLHDSA.n)
        for i in 0..<(leaves >> z) {
          var adrs = base
          adrs.setTypeAndClear(.tree)
          adrs.word2 = UInt32(z)
          adrs.word3 = UInt32(i)
          hash(adrs, below, from: 2 * i * SLHDSA.n, count: 2 * SLHDSA.n, into: &above, at: i * SLHDSA.n)
        }
        levels.append(above)
      }
      return (levels, levels[SLHDSA.hp])
    }

    /// ht_sign (Algorithm 12), with each layer's xmss_sign (Algorithm 10) read off its tree.
    func htSign(_ message: [UInt8], idxTree: UInt64, idxLeaf: UInt32) -> [UInt8] {
      var out = [UInt8]()
      out.reserveCapacity(SLHDSA.d * (SLHDSA.len + SLHDSA.hp) * SLHDSA.n)
      var tree = idxTree, leaf = Int(idxLeaf), signed = message
      for j in 0..<SLHDSA.d {
        if j > 0 {
          leaf = Int(tree & UInt64((1 << SLHDSA.hp) - 1))
          tree >>= UInt64(SLHDSA.hp)
        }
        var adrs = Address()
        adrs.layer = UInt32(j)
        adrs.tree = tree
        let (levels, root) = xmssTree(adrs)
        var wots = adrs
        wots.setTypeAndClear(.wotsHash)
        wots.word1 = UInt32(leaf)
        out += wotsSign(signed, wots)
        for z in 0..<SLHDSA.hp {
          let sibling = (leaf >> z) ^ 1
          out += levels[z][sibling * SLHDSA.n..<(sibling + 1) * SLHDSA.n]
        }
        signed = root
      }
      return out
    }

    /// fors_sign (Algorithm 16) and fors_pkFromSig (Algorithm 17) together: the signature, and the
    /// FORS public key the hypertree signs. `adrs` is of type FORS_TREE with its key pair set.
    func forsSign(_ md: [UInt8], _ adrs: Address) -> (signature: [UInt8], publicKey: [UInt8]) {
      let indices = SLHDSA.base2b(md, SLHDSA.a, SLHDSA.k)
      let leaves = 1 << SLHDSA.a
      var sig = [UInt8]()
      sig.reserveCapacity(SLHDSA.k * (SLHDSA.a + 1) * SLHDSA.n)
      var roots = [UInt8](repeating: 0, count: SLHDSA.k * SLHDSA.n)
      var secret = [UInt8](repeating: 0, count: SLHDSA.n)
      for i in 0..<SLHDSA.k {
        var level = [UInt8](repeating: 0, count: leaves * SLHDSA.n)
        for t in 0..<leaves {
          let index = UInt32(i * leaves + t)
          // fors_skGen (Algorithm 14).
          var sk = adrs
          sk.setTypeAndClear(.forsPrf)
          sk.word1 = adrs.word1
          sk.word3 = index
          prf(sk, into: &secret, at: 0)
          if t == indices[i] { sig += secret }
          var node = adrs
          node.word2 = 0
          node.word3 = index
          hash(node, secret, count: SLHDSA.n, into: &level, at: t * SLHDSA.n)
        }
        var auth = [UInt8]()
        for z in 1...SLHDSA.a {
          let sibling = (indices[i] >> (z - 1)) ^ 1
          auth += level[sibling * SLHDSA.n..<(sibling + 1) * SLHDSA.n]
          let count = leaves >> z
          var above = [UInt8](repeating: 0, count: count * SLHDSA.n)
          for t in 0..<count {
            var node = adrs
            node.word2 = UInt32(z)
            node.word3 = UInt32(i * count + t)
            hash(node, level, from: 2 * t * SLHDSA.n, count: 2 * SLHDSA.n, into: &above, at: t * SLHDSA.n)
          }
          level = above
        }
        sig += auth
        roots.replaceSubrange(i * SLHDSA.n..<(i + 1) * SLHDSA.n, with: level)
      }
      var pk = adrs
      pk.setTypeAndClear(.forsRoots)
      pk.word1 = adrs.word1
      var publicKey = [UInt8](repeating: 0, count: SLHDSA.n)
      hash(pk, roots, count: roots.count, into: &publicKey, at: 0)
      return (sig, publicKey)
    }
  }
}
