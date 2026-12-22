// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Minimal declarations for the few Node.js built-in modules this package
// uses, so that it typechecks without @types/node (zero npm dependencies).

declare module "node:crypto" {
  export interface Hash {
    /** A string is hashed as its UTF-8 bytes. */
    update(data: Uint8Array | string): Hash;
    digest(): Uint8Array;
    digest(encoding: "hex"): string;
  }
  export function createHash(algorithm: string): Hash;
  export function randomBytes(size: number): { toString(encoding: "hex"): string };

  export interface KeyObject {
    readonly type: string;
    export(options: { format: "jwk" }): { kty?: string; crv?: string; x?: string; d?: string };
  }
  export function createPublicKey(
    key:
      | KeyObject
      | { key: { kty: string; crv: string; x: string }; format: "jwk" }
      | { key: Uint8Array; format: "der"; type: "spki" },
  ): KeyObject;
  export function createPrivateKey(key: { key: Uint8Array; format: "der"; type: "pkcs8" }): KeyObject;
  export function verify(algorithm: null, data: Uint8Array, key: KeyObject, signature: Uint8Array): boolean;
  export function sign(algorithm: null, data: Uint8Array, key: KeyObject): Uint8Array;
}

declare module "node:fs" {
  export function readFileSync(path: string | number): Uint8Array;
  export function existsSync(path: string): boolean;
  export function openSync(path: string, flags: string): number;
  export function readSync(fd: number, buffer: Uint8Array, offset: number, length: number, position: number | null): number;
  export function closeSync(fd: number): void;
  export function writeFileSync(file: string | number, data: Uint8Array | string): void;
  export function fsyncSync(fd: number): void;
  export function renameSync(from: string, to: string): void;
  export function rmSync(path: string, options?: { force?: boolean; recursive?: boolean }): void;
  export function mkdirSync(path: string): void;
  export function mkdtempSync(prefix: string): string;
  export function readdirSync(path: string): string[];
}

declare module "node:os" {
  export function tmpdir(): string;
}

declare module "node:path" {
  export function join(...parts: string[]): string;
  export function dirname(p: string): string;
  export function basename(p: string): string;
}

declare module "node:url" {
  export function fileURLToPath(url: string): string;
}

declare module "node:child_process" {
  export function spawnSync(
    command: string,
    args: readonly string[],
    options: { input?: string | Uint8Array; encoding: "utf8"; cwd?: string },
  ): { status: number | null; stdout: string; stderr: string; error?: Error };
}

declare module "node:process" {
  interface WritableLike {
    write(data: string | Uint8Array): boolean;
  }
  const process: {
    argv: string[];
    execPath: string;
    exitCode: number | undefined;
    stdout: WritableLike;
    stderr: WritableLike;
    exit(code?: number): never;
  };
  export default process;
}

declare module "node:test" {
  type Fn = () => void | Promise<void>;
  export function test(name: string, fn: Fn): void;
  export function describe(name: string, fn: () => void): void;
}

declare module "node:assert/strict" {
  interface Assert {
    (value: unknown, message?: string): asserts value;
    equal(actual: unknown, expected: unknown, message?: string): void;
    notEqual(actual: unknown, expected: unknown, message?: string): void;
    deepEqual(actual: unknown, expected: unknown, message?: string): void;
    notDeepEqual(actual: unknown, expected: unknown, message?: string): void;
    ok(value: unknown, message?: string): asserts value;
    throws(fn: () => unknown, message?: string): void;
    throws(fn: () => unknown, error: RegExp | (new (message?: string) => Error), message?: string): void;
    match(value: string, re: RegExp, message?: string): void;
    fail(message?: string): never;
  }
  const assert: Assert;
  export default assert;
}

interface ImportMeta {
  readonly url: string;
}
