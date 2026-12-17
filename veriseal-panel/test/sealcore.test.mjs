/**
 * Equivalence + tamper test for the panel's verification core.
 *
 * Compiles src/sealcore.ts with tsc, then runs it (Node's WebCrypto) against a
 * committed manifest that was sealed by the Python `veriseal` CLI. Asserts:
 *   - the genuine manifest verifies (signature + Merkle root), and the recomputed
 *     root equals the root the Python tool signed (byte-for-byte equivalence);
 *   - a flipped leaf hash fails both Merkle and signature checks;
 *   - an altered signed field fails the signature check;
 *   - a non-manifest input is rejected;
 *   - the parser accepts and rejects the same texts as Python (conformance/parse-cases.json).
 *
 * Run: node test/sealcore.test.mjs   (needs the dev dependencies installed)
 */
import { execSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const root = join(here, "..");

// The Merkle root the Python veriseal CLI produced for this fixture.
const EXPECTED_ROOT = "9a75174f04a956e947427887468f63381b3914cafbc3f83b052620a2bc04a581";

let failures = 0;
function check(label, cond) {
  const ok = Boolean(cond);
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}`);
  if (!ok) failures++;
}

// 1. Compile sealcore.ts to an ESM module we can import.
const out = mkdtempSync(join(tmpdir(), "sealcore-"));
const tsconfig = join(out, "tsconfig.json");
writeFileSync(
  tsconfig,
  JSON.stringify({
    compilerOptions: {
      target: "ES2022",
      module: "ES2022",
      moduleResolution: "bundler",
      lib: ["ES2022", "DOM"],
      strict: true,
      skipLibCheck: true,
      outDir: out,
    },
    include: [join(root, "src/sealcore.ts")],
  }),
);
execSync(`npx tsc -p "${tsconfig}"`, { cwd: root, stdio: "inherit" });

const { checkSeal, parseManifest, canonicalize, crossCheckShape, merkleRootFromLeaves } =
  await import("file://" + join(out, "sealcore.js").replace(/\\/g, "/"));

const sealText = readFileSync(join(here, "fixtures/sample.seal.json"), "utf8");

// 2. Genuine manifest.
const manifest = parseManifest(sealText);
const genuineKey = manifest.signature.public_key;

// Unpinned: signature + Merkle pass, but ok is false: authenticity to a real
// identity is not established without an out-of-band key (SPEC 8).
const genuine = await checkSeal(manifest);
check("genuine, unpinned -> signature valid", genuine.signatureOk);
check("genuine, unpinned -> merkle valid", genuine.merkleOk);
check("genuine, unpinned -> NOT ok (no key pinned)", !genuine.ok);
check("genuine, unpinned -> pubkeyPinned false", genuine.pubkeyPinned === false);
check("  recomputed root matches the Python-signed root", genuine.recomputedRoot === EXPECTED_ROOT);
check("  signed root == recomputed root", genuine.signedRoot === genuine.recomputedRoot);

// Pinned to the correct key: fully verified.
const pinnedOk = await checkSeal(manifest, genuineKey);
check("genuine, correct key pinned -> ok", pinnedOk.ok);
check("  pubkeyPinned true", pinnedOk.pubkeyPinned === true);
check("  pubkeyOk true", pinnedOk.pubkeyOk === true);

// Pinned to a different key: not ok, key mismatch flagged.
const otherKey =
  "-----BEGIN PUBLIC KEY-----\n" +
  "MCowBQYDK2VwAyEA" +
  "Ghr6mVpJvJ5t6b4hZ7WcM0kQwErTyUiOpAsDfGhJkL=\n" +
  "-----END PUBLIC KEY-----\n";
const pinnedBad = await checkSeal(manifest, otherKey);
check("genuine, wrong key pinned -> NOT ok", !pinnedBad.ok);
check("  pubkeyPinned true", pinnedBad.pubkeyPinned === true);
check("  pubkeyOk false", pinnedBad.pubkeyOk === false);
check("  signature still valid (only the pin fails)", pinnedBad.signatureOk);

// 3. Flipped leaf hash.
const flipped = parseManifest(sealText);
flipped.leaves[3].leaf_hash = "00".repeat(32);
const flippedRes = await checkSeal(flipped);
check("flipped leaf hash -> not ok", !flippedRes.ok);
check("  merkle fails", !flippedRes.merkleOk);
check("  signature fails (covers leaves)", !flippedRes.signatureOk);

// 4. Altered signed field.
const altered = parseManifest(sealText);
altered.messages.count = 999;
const alteredRes = await checkSeal(altered);
check("altered messages.count -> signature fails", !alteredRes.signatureOk && !alteredRes.ok);

// 5. Not a manifest.
const bad = await checkSeal({ foo: 1 });
check("non-manifest input rejected", !bad.ok && typeof bad.error === "string");

// 6. Coverage cross-check.
const shape = crossCheckShape(manifest, { topics: new Set(["/pose", "/status", "/extra"]) });
check("crossCheckShape flags unsealed topic", shape.extraTopics.join(",") === "/extra");

// 7. Large leaf count (1237 leaves, not a power of two, well above the small
// fixture size). Locks the multi-level tree output to the Python reference
// (src/veriseal/merkle.py) over the same leaves, catching a wrong domain separator,
// sort order, or split rule.
const large = JSON.parse(readFileSync(join(here, "fixtures/large-leaves.json"), "utf8"));
const largeRoot = await merkleRootFromLeaves(large.leaves);
check(
  `large leaf count (n=${large.leaves.length}) root matches Python`,
  largeRoot === large.root,
);

// 8. Parser agreement: the shared cases record what the Python reference accepts
// (with its canonical bytes) and rejects (null), e.g. 1.7e18 must be rejected.
const parseCases = JSON.parse(
  readFileSync(join(root, "..", "conformance", "parse-cases.json"), "utf8"),
).cases;
for (const { text, canonical } of parseCases) {
  let got;
  try {
    got = canonicalize(parseManifest(text));
  } catch {
    got = null;
  }
  check(`parse case ${JSON.stringify(text).slice(0, 50)} agrees with Python`, got === canonical);
}

// Topics sort by code point, as in Python: U+FFFF comes before U+1F600, although its
// UTF-16 code unit (0xFFFF) is larger than the emoji's first one (0xD83D).
{
  const { createHash } = await import("node:crypto");
  const astral = [
    { index: 0, topic: "\u{1F600}", log_time: 5, leaf_hash: "22".repeat(32) },
    { index: 1, topic: "￿", log_time: 5, leaf_hash: "11".repeat(32) },
  ];
  const want = createHash("sha256")
    .update(Buffer.from("01" + "11".repeat(32) + "22".repeat(32), "hex"))
    .digest("hex");
  check("leaf topics sort by code point, as Python does", (await merkleRootFromLeaves(astral)) === want);
}

rmSync(out, { recursive: true, force: true });

if (failures > 0) {
  console.error(`\n${failures} check(s) failed`);
  process.exit(1);
}
console.log("\nAll checks passed — panel core matches the Python reference.");
