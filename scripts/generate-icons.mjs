/**
 * Pure Node.js PNG icon generator for CookieLens (no external dependencies).
 * Generates anti-aliased RGBA PNG icons: 16x16, 48x48, 128x128.
 *
 * Usage: node scripts/generate-icons.mjs
 */
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ICONS_DIR = path.resolve(__dirname, "..", "icons");
const SIZES = [16, 48, 128];

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buffer) {
  let crc = 0xffffffff;
  for (let i = 0; i < buffer.length; i++) {
    crc = CRC_TABLE[(crc ^ buffer[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "ascii");
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([length, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const rowStart = y * (stride + 1);
    raw[rowStart] = 0; // filter type None
    rgba.copy(raw, rowStart + 1, y * stride, (y + 1) * stride);
  }

  const compressed = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    makeChunk("IHDR", ihdr),
    makeChunk("IDAT", compressed),
    makeChunk("IEND", Buffer.alloc(0))
  ]);
}

function roundedRectSdf(x, y, cx, cy, hw, hh, r) {
  const dx = Math.abs(x - cx) - hw + r;
  const dy = Math.abs(y - cy) - hh + r;
  const outside = Math.hypot(Math.max(dx, 0), Math.max(dy, 0));
  const inside = Math.min(Math.max(dx, dy), 0);
  return outside + inside - r;
}

function distToSegment(px, py, ax, ay, bx, by) {
  const abx = bx - ax;
  const aby = by - ay;
  const apx = px - ax;
  const apy = py - ay;
  const denom = abx * abx + aby * aby || 1;
  const t = Math.max(0, Math.min(1, (apx * abx + apy * aby) / denom));
  return Math.hypot(px - (ax + abx * t), py - (ay + aby * t));
}

function blendPixel(buf, idx, r, g, b, alpha) {
  if (alpha <= 0) return;
  const a = Math.min(1, Math.max(0, alpha));
  const dstA = buf[idx + 3] / 255;
  const outA = a + dstA * (1 - a);
  if (outA <= 0) return;
  buf[idx] = Math.round((r * a + buf[idx] * dstA * (1 - a)) / outA);
  buf[idx + 1] = Math.round((g * a + buf[idx + 1] * dstA * (1 - a)) / outA);
  buf[idx + 2] = Math.round((b * a + buf[idx + 2] * dstA * (1 - a)) / outA);
  buf[idx + 3] = Math.round(outA * 255);
}

function coverageFromSdf(sdf, softness) {
  return Math.max(0, Math.min(1, 0.5 - sdf / softness));
}

function drawIcon(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const scale = size / 128;
  const samples = size <= 16 ? 4 : 2;
  const invSamples = 1 / samples;
  const aa = 0.9;

  // Geometry in normalized [0..128] space
  const cookieCx = 56;
  const cookieCy = 58;
  const cookieR = 32;
  const biteCx = 82;
  const biteCy = 35;
  const biteR = 12;

  const chips = [
    { x: 43, y: 46, r: 4.8 },
    { x: 58, y: 43, r: 3.9 },
    { x: 42, y: 65, r: 4.3 },
    { x: 59, y: 62, r: 5.0 },
    { x: 50, y: 76, r: 3.8 }
  ];

  const lensCx = 71;
  const lensCy = 69;
  const lensR = 23;
  const lensStroke = size <= 16 ? 9.5 : 7.2;

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let rAcc = 0;
      let gAcc = 0;
      let bAcc = 0;
      let aAcc = 0;

      for (let sy = 0; sy < samples; sy++) {
        for (let sx = 0; sx < samples; sx++) {
          const px = (x + (sx + 0.5) * invSamples) / scale;
          const py = (y + (sy + 0.5) * invSamples) / scale;

          const tmp = [0, 0, 0, 0];

          // 1. Rounded indigo gradient background
          const bgSdf = roundedRectSdf(px, py, 64, 64, 58, 58, 28);
          const bgAlpha = coverageFromSdf(bgSdf, aa);
          if (bgAlpha > 0) {
            const t = Math.max(0, Math.min(1, (px + py) / 256));
            const br = Math.round(37 + (79 - 37) * t);
            const bg = Math.round(99 + (70 - 99) * t);
            const bb = Math.round(235 + (229 - 235) * t);
            blendPixel(tmp, 0, br, bg, bb, bgAlpha);
          }

          // Subtle top-left gloss
          if (bgAlpha > 0 && py < 68) {
            const shine = Math.max(0, 1 - Math.hypot(px - 34, py - 24) / 72);
            blendPixel(tmp, 0, 255, 255, 255, shine * 0.14 * bgAlpha);
          }

          // 2. Cookie body with small top-right bite
          const dCookie = Math.hypot(px - cookieCx, py - cookieCy) - cookieR;
          const dBite = Math.hypot(px - biteCx, py - biteCy) - biteR;
          const cookieSdf = Math.max(dCookie, -dBite);
          const cookieAlpha = coverageFromSdf(cookieSdf, aa);
          if (cookieAlpha > 0) {
            const shade = Math.max(0, Math.min(1, (py - (cookieCy - cookieR)) / (cookieR * 2)));
            const cr = Math.round(244 - 28 * shade);
            const cg = Math.round(188 - 44 * shade);
            const cb = Math.round(112 - 38 * shade);
            blendPixel(tmp, 0, cr, cg, cb, cookieAlpha);

            // Warm crust edge
            const edgeSdf = Math.abs(cookieSdf + 2.2) - 2.2;
            const edgeAlpha = coverageFromSdf(edgeSdf, aa) * cookieAlpha * 0.45;
            blendPixel(tmp, 0, 160, 96, 40, edgeAlpha);

            // Chocolate chips
            for (const chip of chips) {
              const chipSdf = Math.hypot(px - chip.x, py - chip.y) - chip.r;
              const chipAlpha = coverageFromSdf(chipSdf, aa) * cookieAlpha;
              if (chipAlpha > 0) {
                blendPixel(tmp, 0, 92, 52, 26, chipAlpha);
              }
            }
          }

          // 3. Magnifying lens glass tint
          const dLensFill = Math.hypot(px - lensCx, py - lensCy) - (lensR - lensStroke * 0.45);
          const lensFillAlpha = coverageFromSdf(dLensFill, aa);
          if (lensFillAlpha > 0) {
            blendPixel(tmp, 0, 224, 242, 254, lensFillAlpha * 0.28);
            // Tiny reflection arc
            const glareDist = Math.hypot(px - (lensCx - 8), py - (lensCy - 8)) - 4.5;
            blendPixel(tmp, 0, 255, 255, 255, coverageFromSdf(glareDist, 1.5) * 0.52 * lensFillAlpha);
          }

          // 4. Magnifying handle
          const handleDist = distToSegment(px, py, 87, 85, 105, 103) - (size <= 16 ? 7.0 : 6.0);
          const handleAlpha = coverageFromSdf(handleDist, aa);
          if (handleAlpha > 0) {
            blendPixel(tmp, 0, 15, 23, 42, handleAlpha);
            const handleHi = distToSegment(px, py, 88, 84, 104, 100) - 2.2;
            blendPixel(tmp, 0, 56, 189, 248, coverageFromSdf(handleHi, aa) * handleAlpha * 0.5);
          }

          // 5. Magnifying ring (outer crisp white border + bright cyan inner ring)
          const ringCenter = Math.abs(Math.hypot(px - lensCx, py - lensCy) - lensR);
          const outerRingAlpha = coverageFromSdf(ringCenter - lensStroke * 0.58, aa);
          if (outerRingAlpha > 0) {
            blendPixel(tmp, 0, 248, 250, 252, outerRingAlpha);
          }
          const innerRingAlpha = coverageFromSdf(ringCenter - lensStroke * 0.28, aa);
          if (innerRingAlpha > 0) {
            blendPixel(tmp, 0, 14, 165, 233, innerRingAlpha);
          }

          const a = tmp[3] / 255;
          rAcc += tmp[0] * a;
          gAcc += tmp[1] * a;
          bAcc += tmp[2] * a;
          aAcc += a;
        }
      }

      const count = samples * samples;
      const outA = aAcc / count;
      const idx = (y * size + x) * 4;
      if (outA > 0) {
        rgba[idx] = Math.round(rAcc / aAcc);
        rgba[idx + 1] = Math.round(gAcc / aAcc);
        rgba[idx + 2] = Math.round(bAcc / aAcc);
        rgba[idx + 3] = Math.round(outA * 255);
      }
    }
  }

  return encodePng(size, size, rgba);
}

function main() {
  fs.mkdirSync(ICONS_DIR, { recursive: true });
  for (const size of SIZES) {
    const outPath = path.join(ICONS_DIR, `icon${size}.png`);
    const png = drawIcon(size);
    fs.writeFileSync(outPath, png);
    console.log(`Generated ${outPath} (${png.length} bytes)`);
  }
}

main();
