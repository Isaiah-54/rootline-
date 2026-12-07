/**
 * Types for the vendored qrcode-generator 1.4.4 by Kazuhiko Arase,
 * MIT licensed, in qrcode-generator.cjs beside this file. Vendored
 * so the pairing QR code is drawn locally in the browser with no
 * external script and the pairing link never leaves the page.
 */
declare namespace qrcodeGenerator {
  interface QrCode {
    addData(data: string): void;
    make(): void;
    getModuleCount(): number;
    isDark(row: number, col: number): boolean;
  }
}

declare function qrcodeGenerator(
  typeNumber: number,
  errorCorrectionLevel: string,
): qrcodeGenerator.QrCode;

export = qrcodeGenerator;
