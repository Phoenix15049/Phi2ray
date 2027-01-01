import { api } from "./api";

/** Enough for any screenshot; larger photos are scaled down first. */
const MAX_SIDE = 4096;
const MAX_PIXELS = 8_000_000;

export const isPicture = (file: File) => /^image\/(?!svg)/.test(file.type);

/** The text of every QR code in a picture file. Decoded in the window, read by the backend. */
export async function readQrPicture(file: File): Promise<string[]> {
  const image = await createImageBitmap(file);
  try {
    const scale = Math.min(1, MAX_SIDE / Math.max(image.width, image.height), Math.sqrt(MAX_PIXELS / (image.width * image.height)));
    const width = Math.max(1, Math.floor(image.width * scale));
    const height = Math.max(1, Math.floor(image.height * scale));
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext("2d", { willReadFrequently: true })!;
    // Transparent codes are drawn for a light page.
    context.fillStyle = "#fff";
    context.fillRect(0, 0, width, height);
    context.drawImage(image, 0, 0, width, height);
    const { data } = context.getImageData(0, 0, width, height);
    const grey = new Uint8Array(width * height);
    for (let i = 0; i < grey.length; i++) grey[i] = (data[i * 4] * 77 + data[i * 4 + 1] * 150 + data[i * 4 + 2] * 29) >> 8;
    let binary = "";
    for (let i = 0; i < grey.length; i += 0x8000) binary += String.fromCharCode(...grey.subarray(i, i + 0x8000));
    return await api.readQr(width, height, btoa(binary));
  } finally {
    image.close();
  }
}
