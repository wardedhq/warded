// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

/**
 * A usage error: the entry point does not run its algorithm and gives no
 * result, and the error has no code. It is raised when `at` is not a valid
 * timestamp (RFC-0004 §8.1, RFC-0005 §9.1, RFC-0007 §8.1), when the supplied
 * key history fails one of H1–H6 (RFC-0002 §6.6), and when the `identity` or
 * the `anchor` of SnapshotKeyEvents is malformed (RFC-0002 §8.2). The message
 * is informative.
 */
export class UsageError extends Error {}
