export function simpleCRC32(buffer: Uint8Array): number {
  let crc = 0xFFFFFFFF >>> 0;

  for(let i = 0; i < buffer.length; i++) {
    crc ^= buffer[i];

    for(let j = 0; j < 8; j++) {
      const bit = crc & 1;
      crc = (crc >>> 1) >>> 0;

      if(bit) {
        crc = (crc ^ 0xEDB88320) >>> 0;
      }
    }
  }

  crc = (~crc) >>> 0;
  return crc;
}
