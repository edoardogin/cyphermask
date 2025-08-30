import 'dart:typed_data';
import 'models.dart';
import 'session.dart';
import 'packet.dart';

class FileIO {
  static Future<FileSendResult> encryptFile({
    required Session session,
    required Uint8List fileBytes,
    required String fileName,
    String? mimeType,
    int chunkSize = 32 * 1024,
  }) async {
    final total = fileBytes.length;
    final chunks = (total + chunkSize - 1) ~/ chunkSize;

    final pkts = <PacketLite>[];
    for (var i = 0; i < chunks; i++) {
      final start = i * chunkSize;
      final end = (start + chunkSize > total) ? total : start + chunkSize;
      final slice = fileBytes.sublist(start, end);

      // opzionalmente AAD con indice chunk
      final p = await session.encrypt(
  plaintext: slice,
);
      pkts.add(PacketLite(p.toBytes()));
    }

    final manifest = FileManifest(
      fileName: fileName,
      fileSize: total,
      chunkSize: chunkSize,
      chunks: chunks,
      mimeType: mimeType,
    );

    return FileSendResult(manifest: manifest, wire: pkts);
  }

  static Future<Uint8List> decryptFile({
    required Session session,
    required FileManifest manifest,
    required List<PacketLite> chunks,
  }) async {
    if (chunks.length != manifest.chunks) {
      throw StateError('Chunks mismatch: expected ${manifest.chunks}, got ${chunks.length}');
    }
    final out = BytesBuilder();

    for (var i = 0; i < chunks.length; i++) {
      final pkt = Packet.fromBytes(chunks[i].bytes);
      final res = await session.decrypt(pkt);
      out.add(res.plaintext);
    }

    final bytes = out.toBytes();
    if (bytes.length != manifest.fileSize) {
      throw StateError('Reassembled size mismatch: ${bytes.length} != ${manifest.fileSize}');
    }
    return Uint8List.fromList(bytes);
  }
}
