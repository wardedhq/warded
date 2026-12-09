// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Minimal declarations for the few Node.js built-in modules this package
// uses, so that it typechecks without @types/node (zero npm dependencies).

declare module "node:crypto" {
  export interface Hash {
    update(data: Uint8Array): Hash;
    digest(): Uint8Array;
  }
  export function createHash(algorithm: string): Hash;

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
}

declare module "node:path" {
  export function join(...parts: string[]): string;
  export function dirname(p: string): string;
}

declare module "node:url" {
  export function fileURLToPath(url: string): string;
}

declare module "node:child_process" {
  export function spawnSync(
    command: string,
    args: readonly string[],
    options: { input?: string; encoding: "utf8" },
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
    match(value: string, re: RegExp, message?: string): void;
    fail(message?: string): never;
  }
  const assert: Assert;
  export default assert;
}

interface ImportMeta {
  readonly url: string;
}
