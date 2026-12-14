import assert from "node:assert/strict";
import test from "node:test";
import worker from "./src/index.js";

const full = "0123456789";
const metadata = {
  size: full.length,
  httpEtag: '"current"',
  writeHttpMetadata(headers) {
    headers.set("content-type", "video/mp4");
  },
};

const env = {
  BUCKET: {
    async get(_path, { range } = {}) {
      const header = range?.get("Range");
      if (!header) return { ...metadata, body: full };

      const match = /^bytes=(\d+)-(\d*)$/.exec(header);
      if (!match) return { ...metadata, body: full };

      const offset = Number(match[1]);
      if (offset >= full.length) {
        throw new Error("Range not satisfiable (10039)");
      }
      const end = match[2]
        ? Math.min(Number(match[2]), full.length - 1)
        : full.length - 1;
      const body = full.slice(offset, end + 1);
      return { ...metadata, range: { offset, length: body.length }, body };
    },
    async head() {
      return metadata;
    },
  },
};

function request(headers) {
  return worker.fetch(
    new Request("https://example.com/video.mp4", { headers }),
    env
  );
}

test("serves the whole file without Range", async () => {
  const response = await request({});
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Accept-Ranges"), "bytes");
  assert.equal(response.headers.get("ETag"), '"current"');
  assert.equal(response.headers.get("Content-Range"), null);
  assert.equal(await response.text(), full);
});

test("serves the requested bytes with 206", async () => {
  const response = await request({ Range: "bytes=5-" });
  assert.equal(response.status, 206);
  assert.equal(response.headers.get("Content-Range"), "bytes 5-9/10");
  assert.equal(await response.text(), "56789");
});

test("returns 416 with the file size for an unsatisfiable range", async () => {
  const response = await request({ Range: "bytes=10-" });
  assert.equal(response.status, 416);
  assert.equal(response.headers.get("Content-Range"), "bytes */10");
});

test("falls back to the whole file when If-Range is present", async () => {
  const response = await request({
    Range: "bytes=5-",
    "If-Range": '"current"',
  });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Content-Range"), null);
  assert.equal(await response.text(), full);
});