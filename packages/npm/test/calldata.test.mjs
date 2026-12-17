import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  CANONICAL_CANDIDATE_ADDRESS,
  GLAUX_SLH_VERIFIER_RUNTIME_BYTECODE,
  GLAUX_SLH_VERIFIER_SELECTOR,
  decodeVerifyPureReturn,
  encodeVerifyMessage32Calldata,
  encodeVerifyPureCalldata,
} from "@glaux-eth/slh-dsa-verifier";
import * as calldata from "@glaux-eth/slh-dsa-verifier/calldata";

const publicKey = `0x${"aBcD".repeat(16)}`;
const signature = `0x${"eF".repeat(7856)}`;
const word = (value) => value.toString(16).padStart(64, "0");

function assertLayout(encoded, expectedBytes, expectedOffsets, expectedPadding) {
  assert.equal(encoded.slice(0, 10), "0x3187b2d4");
  assert.match(encoded, /^0x[0-9a-f]+$/);
  const args = encoded.slice(10);
  for (const [index, bytes] of expectedBytes.entries()) {
    const offset = expectedOffsets[index];
    const padding = expectedPadding[index];
    assert.equal(args.slice(index * 64, (index + 1) * 64), word(offset), `offset ${index}`);
    const start = offset * 2;
    const payload = bytes.toLowerCase();
    assert.equal(args.slice(start, start + 64), word(payload.length / 2), `length ${index}`);
    assert.equal(args.slice(start + 64, start + 64 + payload.length), payload, `payload ${index}`);
    assert.equal(
      args.slice(start + 64 + payload.length, start + 64 + payload.length + padding * 2),
      "00".repeat(padding),
      `padding ${index}`,
    );
  }
  assert.equal(args.length / 2, expectedOffsets[3] + 32 + expectedBytes[3].length / 2 + expectedPadding[3]);
}

test("exports the exact selector and exposes calldata helpers at both entry points", () => {
  assert.equal(GLAUX_SLH_VERIFIER_SELECTOR, "0x3187b2d4");
  assert.equal(encodeVerifyPureCalldata, calldata.encodeVerifyPureCalldata);
  assert.equal(encodeVerifyMessage32Calldata, calldata.encodeVerifyMessage32Calldata);
  assert.equal(decodeVerifyPureReturn, calldata.decodeVerifyPureReturn);
});

for (const [size, paddedBytes] of [[0, 0], [1, 32], [31, 32], [32, 32], [33, 64], [255, 256]]) {
  test(`encodes exact ABI offsets, tails, and padding for a ${size}-byte context`, () => {
    const context = Uint8Array.from({ length: size }, (_, i) => i + 1);
    const message = Buffer.from("1234567890abcdef".repeat(4) + "010203", "hex");
    const encoded = encodeVerifyPureCalldata(publicKey, context, message, signature);
    assertLayout(
      encoded,
      [publicKey.slice(2), Buffer.from(context).toString("hex"), message.toString("hex"), signature.slice(2)],
      [128, 192, 224 + paddedBytes, 320 + paddedBytes],
      [0, paddedBytes - size, 29, 16],
    );
  });
}

test("encodes consecutive empty context and message tails", () => {
  assertLayout(
    encodeVerifyPureCalldata(Buffer.from(publicKey.slice(2), "hex"), "0x", new Uint8Array(), signature),
    [publicKey.slice(2), "", "", signature.slice(2)],
    [128, 192, 224, 256],
    [0, 0, 0, 16],
  );
});

test("normalizes typed-array views without including adjacent bytes", () => {
  const surrounding = new Uint8Array([0x99, 0xca, 0xfe, 0x99]);
  const context = surrounding.subarray(1, 3);
  const signatureBytes = new Uint8Array(7856).fill(0xef);
  assert.equal(
    encodeVerifyPureCalldata(publicKey, context, new Uint8Array([0xab]), signatureBytes),
    encodeVerifyPureCalldata(publicKey, "0xCAFE", "0xAB", signature),
  );
});

test("encodes distinct public key and 32-byte message arguments in public-key-first order", () => {
  const message32 = Uint8Array.from({ length: 32 }, (_, i) => i);
  const messageHex = Buffer.from(message32).toString("hex");
  const encoded = encodeVerifyMessage32Calldata(publicKey, message32, signature);
  assert.equal(encoded, encodeVerifyPureCalldata(publicKey, "0x", message32, signature));
  assertLayout(
    encoded,
    [publicKey.slice(2), "", messageHex, signature.slice(2)],
    [128, 192, 224, 288],
    [0, 0, 0, 16],
  );
  assert.equal(encoded, encodeVerifyMessage32Calldata(publicKey, `0x${messageHex.toUpperCase()}`, signature));
  for (const size of [31, 33]) {
    assert.throws(() => encodeVerifyMessage32Calldata(publicKey, new Uint8Array(size), signature), {
      name: "RangeError",
      message: "message32 must be exactly 32 bytes",
    });
  }
});

test("rejects a detached Uint8Array message", () => {
  const message = new Uint8Array([1, 2]);
  if (typeof message.buffer.transfer === "function") {
    message.buffer.transfer();
  } else {
    structuredClone(message.buffer, { transfer: [message.buffer] });
  }
  assert.throws(() => encodeVerifyPureCalldata(publicKey, "0x", message, signature), TypeError);
});

test("encodes the indexed bytes of a Uint8Array with a custom iterator", () => {
  class CustomIteratorBytes extends Uint8Array {
    *[Symbol.iterator]() {
      yield 0xff;
    }
  }

  assert.equal(
    encodeVerifyPureCalldata(publicKey, "0x", new CustomIteratorBytes([1, 2]), signature),
    encodeVerifyPureCalldata(publicKey, "0x", "0x0102", signature),
  );
});

test("rejects malformed, unprefixed, or odd-length hex and unsupported input types", () => {
  for (const message of ["0x0z", "0x1", "0xA A", "0x12\r\n"]) {
    assert.throws(() => encodeVerifyPureCalldata(publicKey, "0x", message, signature), {
      name: "TypeError",
      message: "message must contain an even number of hexadecimal digits",
    });
  }
  assert.throws(() => encodeVerifyPureCalldata(publicKey, "aa", "0x", signature), {
    name: "TypeError",
    message: "context must start with 0x",
  });
  assert.throws(() => encodeVerifyPureCalldata([0], "0x", "0x", signature), {
    name: "TypeError",
    message: "publicKey must be a 0x-prefixed hex string or Uint8Array",
  });
});

test("rejects incorrect public key, signature, and context byte lengths", () => {
  for (const size of [31, 33]) {
    assert.throws(() => encodeVerifyPureCalldata(new Uint8Array(size), "0x", "0x", signature), {
      name: "RangeError",
      message: "publicKey must be exactly 32 bytes",
    });
  }
  for (const size of [7855, 7857]) {
    assert.throws(() => encodeVerifyPureCalldata(publicKey, "0x", "0x", new Uint8Array(size)), {
      name: "RangeError",
      message: "signature must be exactly 7856 bytes",
    });
  }
  assert.throws(() => encodeVerifyPureCalldata(publicKey, new Uint8Array(256), "0x", signature), {
    name: "RangeError",
    message: "context must be at most 255 bytes",
  });
});

test("decodes canonical true and false from hex and Uint8Array", () => {
  for (const [value, expected] of [[0, false], [1, true]]) {
    const hex = word(value);
    assert.equal(decodeVerifyPureReturn(`0x${hex}`), expected);
    assert.equal(decodeVerifyPureReturn(Uint8Array.from(Buffer.from(hex, "hex"))), expected);
  }
});

test("rejects malformed and incorrectly sized return data", () => {
  for (const returnData of [null, "0x1", "0xzz", "01"]) {
    assert.throws(() => decodeVerifyPureReturn(returnData), TypeError);
  }
  for (const returnData of ["0x", "0x01", new Uint8Array(31), new Uint8Array(33)]) {
    assert.throws(() => decodeVerifyPureReturn(returnData), {
      name: "RangeError",
      message: "returnData must be exactly 32 bytes",
    });
  }
});

test("rejects non-canonical boolean words", () => {
  for (const hex of [word(2), word(256), `01${"00".repeat(30)}01`, "ff".repeat(32)]) {
    assert.throws(() => decodeVerifyPureReturn(`0x${hex}`), {
      name: "RangeError",
      message: "returnData must encode a canonical ABI bool (0 or 1)",
    });
  }
});

test("README example checks chain and runtime bytecode before eth_call", async (t) => {
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const example = readme.match(/```js\r?\n([\s\S]*?)\r?\n```/)?.[1];
  assert.ok(example, "README JavaScript example");
  const packageName = "@glaux-eth/slh-dsa-verifier";
  const source = example.replace(JSON.stringify(packageName), JSON.stringify(import.meta.resolve(packageName)));
  const moduleSource = `${source}\nexport { verifyOnTestnet };`;
  const { verifyOnTestnet } = await import(`data:text/javascript,${encodeURIComponent(moduleSource)}`);

  const message = "0x0102";
  const expectedRequests = [
    { method: "eth_chainId" },
    { method: "eth_getCode", params: [CANONICAL_CANDIDATE_ADDRESS, "latest"] },
    {
      method: "eth_call",
      params: [{
        to: CANONICAL_CANDIDATE_ADDRESS,
        data: encodeVerifyPureCalldata(publicKey, "0x", message, signature),
      }, "latest"],
    },
  ];
  const allowedChain = `0x${(11155111).toString(16)}`;
  const scenarios = [
    ["rejects an unsupported chain", "0x1", GLAUX_SLH_VERIFIER_RUNTIME_BYTECODE, 1, "Unsupported testnet chain ID"],
    ["rejects missing code", allowedChain, "0x", 2, "Unexpected verifier runtime bytecode"],
    ["rejects mismatched code", allowedChain, "0x6000", 2, "Unexpected verifier runtime bytecode"],
    ["calls the verifier with a case-insensitive code match", allowedChain, GLAUX_SLH_VERIFIER_RUNTIME_BYTECODE.toUpperCase(), 3],
  ];
  for (const [description, chainId, code, requestCount, error] of scenarios) {
    await t.test(description, async () => {
      const requests = [];
      const responses = { eth_chainId: chainId, eth_getCode: code, eth_call: `0x${word(1)}` };
      const provider = {
        async request(request) {
          requests.push(request);
          return responses[request.method];
        },
      };
      const result = verifyOnTestnet(provider, publicKey, "0x", message, signature);
      if (error) {
        await assert.rejects(result, { message: error });
      } else {
        assert.equal(await result, true);
      }
      assert.deepEqual(requests, expectedRequests.slice(0, requestCount));
    });
  }
});
