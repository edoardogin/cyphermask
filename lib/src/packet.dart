import 'dart:typed_data';
import 'models.dart';

class Packet {
  static const int version = 1;

  final AeadAlgorithm alg;
  final int counter;
  final List<int> nonce;
  final List<int> ephemeralPublicKey;
  final List<int> ciphertext;

  Packet({
    required this.alg,
    required this.counter,
    required this.nonce,
    required this.ephemeralPublicKey,
    required this.ciphertext,
  });

  List<int> toBytes() {
    final bb = BytesBuilder();
    bb.add([version]);
    bb.add([_algToByte(alg)]);
    bb.add(_u64(counter));
    bb.add([nonce.length]);
    bb.add(nonce);
    bb.add([ephemeralPublicKey.length]);
    bb.add(ephemeralPublicKey);
    bb.add(_u32(ciphertext.length));
    bb.add(ciphertext);
    return bb.toBytes();
  }

  static Packet fromBytes(List<int> bytes) {
    final r = _Reader(bytes);
    final ver = r.u8();
    if (ver != version) {
      throw StateError('Unsupported packet version: $ver');
    }
    final alg = _byteToAlg(r.u8());
    final counter = r.u64();
    final nLen = r.u8();
    final nonce = r.take(nLen);
    final eLen = r.u8();
    final ePk = r.take(eLen);
    final ctLen = r.u32();
    final ct = r.take(ctLen);
    return Packet(
      alg: alg,
      counter: counter,
      nonce: nonce,
      ephemeralPublicKey: ePk,
      ciphertext: ct,
    );
  }

  static int _algToByte(AeadAlgorithm a) =>
      a == AeadAlgorithm.chacha20Poly1305 ? 1 : 2;

  static AeadAlgorithm _byteToAlg(int b) =>
      b == 1 ? AeadAlgorithm.chacha20Poly1305 : AeadAlgorithm.aesGcm;

  static List<int> _u32(int x) {
    final bd = ByteData(4)..setUint32(0, x, Endian.big);
    return bd.buffer.asUint8List();
  }

  static List<int> _u64(int x) {
    final bd = ByteData(8)..setUint64(0, x, Endian.big);
    return bd.buffer.asUint8List();
  }
}

class _Reader {
  final Uint8List _data;
  int _off = 0;
  _Reader(List<int> bytes) : _data = Uint8List.fromList(bytes);

  int u8() => _data[_off++];

  int u32() {
    final v = (_data[_off] << 24) |
        (_data[_off + 1] << 16) |
        (_data[_off + 2] << 8) |
        (_data[_off + 3]);
    _off += 4;
    return v;
  }

  int u64() {
    var v = 0;
    for (var i = 0; i < 8; i++) {
      v = (v << 8) | _data[_off + i];
    }
    _off += 8;
    return v;
  }

  List<int> take(int n) {
    final out = _data.sublist(_off, _off + n);
    _off += n;
    return out;
  }
}
