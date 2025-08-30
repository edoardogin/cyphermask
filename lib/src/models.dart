
enum AeadAlgorithm { chacha20Poly1305, aesGcm }

class SessionOptions {
  final bool sealedSender;
  final int? padToBucket;
  const SessionOptions({this.sealedSender = true, this.padToBucket});
}

class DecryptResult {
  final List<int> plaintext;
  final int counter;
  DecryptResult({required this.plaintext, required this.counter});
}

class FileSendResult {
  final FileManifest manifest;
  final List<PacketLite> wire;
  FileSendResult({required this.manifest, required this.wire});
}

class FileManifest {
  final String fileName;
  final String? mimeType;
  final int fileSize;
  final int chunkSize;
  final int chunks;

  FileManifest({
    required this.fileName,
    required this.fileSize,
    required this.chunkSize,
    required this.chunks,
    this.mimeType,
  });

  Map<String, dynamic> toJson() => {
        'fileName': fileName,
        'mimeType': mimeType,
        'fileSize': fileSize,
        'chunkSize': chunkSize,
        'chunks': chunks,
      };

  static FileManifest fromJson(Map<String, dynamic> j) => FileManifest(
        fileName: j['fileName'],
        mimeType: j['mimeType'],
        fileSize: j['fileSize'],
        chunkSize: j['chunkSize'],
        chunks: j['chunks'],
      );
}

class PacketLite {
  final List<int> bytes;
  PacketLite(this.bytes);
}
