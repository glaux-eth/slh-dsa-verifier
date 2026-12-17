import { readFileSync, rmSync, writeFileSync } from "node:fs";

const packageLicense = new URL("../LICENSE", import.meta.url);
const command = process.argv[2];

if (command === "stage") {
  const license = readFileSync(new URL("../../../LICENSE", import.meta.url));
  if (license.length === 0) {
    throw new Error("Root LICENSE is empty");
  }
  writeFileSync(packageLicense, license);
} else if (command === "clean") {
  rmSync(packageLicense, { force: true });
} else {
  throw new Error("Usage: node scripts/license.mjs <stage|clean>");
}
