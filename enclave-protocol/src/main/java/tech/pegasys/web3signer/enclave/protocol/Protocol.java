/*
 * Copyright 2026 Consensys Incorporated.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */
package tech.pegasys.web3signer.enclave.protocol;

import java.time.Duration;

/** Constants of the enclave signer wire protocol, version 2. */
public final class Protocol {
  public static final int VERSION = 2;

  /**
   * How long the signer may take to answer a request other than {@code LOAD_KEYS}. The signer ends
   * itself, and so its enclave, when a request runs longer.
   */
  public static final Duration REQUEST_TIME_LIMIT = Duration.ofSeconds(30);

  /**
   * How long the signer may take to answer a {@code LOAD_KEYS}. The signer ends itself, and so its
   * enclave, when the request runs longer. A full {@code LOAD_KEYS} of {@code MAX_LOAD_KEYS}
   * entries takes about 8 s on a Nitro host.
   */
  public static final Duration LOAD_KEYS_TIME_LIMIT = Duration.ofMinutes(5);

  // Opcodes: the kind of a request frame
  public static final int STATUS = 0x01;
  public static final int GET_PUBLIC_KEYS = 0x02;

  /** Signs a 32-byte signing root as given. The typed requests below compute the root instead. */
  public static final int SIGN = 0x03;

  /** Signs a block header. The enclave computes the signing root. */
  public static final int SIGN_BLOCK = 0x04;

  /** Signs attestation data. The enclave computes the signing root. */
  public static final int SIGN_ATTESTATION = 0x05;

  /**
   * Signs an object root under the domain of its sign type. The enclave computes the signing root.
   */
  public static final int SIGN_OBJECT_ROOT = 0x06;

  public static final int GET_EVIDENCE = 0x10;
  public static final int UNWRAP_DEK = 0x11;
  public static final int LOAD_KEYS = 0x12;
  public static final int LOAD_TRUST = 0x13;

  // Result codes: the kind of a response frame. 0 to 3 keep their meaning from the consensus
  // req/resp protocol (Success, InvalidRequest, ServerError, ResourceUnavailable); our own codes
  // start at 128.
  public static final int OK = 0;
  public static final int BAD_REQUEST = 1;
  public static final int INTERNAL_ERROR = 2;

  /** Initialized, but missing the key a signing request asked for; see {@link #NOT_INITIALIZED}. */
  public static final int RESOURCE_UNAVAILABLE = 3;

  public static final int UNSUPPORTED = 128;
  public static final int INVALID_STATE = 129;
  public static final int UNWRAP_FAILED = 130;
  public static final int EVIDENCE_FAILED = 131;

  /** A {@code LOAD_KEYS} would take the signer past {@link #MAX_KEYS}. */
  public static final int KEY_LIMIT_REACHED = 132;

  /**
   * A signing request or {@code GET_PUBLIC_KEYS} before any {@code LOAD_KEYS} answered {@code OK}.
   */
  public static final int NOT_INITIALIZED = 133;

  /** A {@code LOAD_TRUST} whose trust certificate the signer does not install. */
  public static final int TRUST_REJECTED = 134;

  /**
   * A request on a connection without a client certificate that the installed trust certificate
   * accepts.
   */
  public static final int UNAUTHORIZED = 135;

  // 136 is reserved

  /** The signing root of a request differs from the one the enclave computed. */
  public static final int SIGNING_ROOT_MISMATCH = 137;

  // Platforms reported by STATUS
  public static final int PLATFORM_DEV = 0;
  public static final int PLATFORM_AWS_NITRO = 1;

  // Evidence types of GET_EVIDENCE
  /** Evidence of the dev platform: no hardware root of trust. */
  public static final int EVIDENCE_DEV = 0;

  /** An AWS Nitro attestation document (COSE_Sign1) whose public key is the release key. */
  public static final int EVIDENCE_AWS_NITRO = 1;

  /** Release blob format 1: the CMS EnvelopedData that AWS KMS returns for a recipient. */
  public static final int BLOB_FORMAT_CMS = 1;

  /** Largest frame body. */
  public static final int MAX_BODY_SIZE = 1_048_576;

  // Field sizes and limits
  public static final int PUBLIC_KEY_SIZE = 48;
  public static final int SIGNING_ROOT_SIZE = 32;
  public static final int ROOT_SIZE = 32;
  public static final int FORK_VERSION_SIZE = 4;
  public static final int SIGNATURE_SIZE = 96;
  public static final int SECRET_KEY_SIZE = 32;
  public static final int DEK_SIZE = 32;
  public static final int BOOT_ID_SIZE = 16;
  public static final int MAX_VERSION_SIZE = 256;
  public static final int MAX_ERROR_MESSAGE_SIZE = 256;
  public static final int MAX_NONCE_SIZE = 64;
  public static final int MAX_RELEASE_KEY_SIZE = 2048;
  public static final int MAX_EVIDENCE_SIZE = 65_536;
  public static final int MAX_BLOB_SIZE = 65_536;
  public static final int MAX_PUBLIC_KEYS_PAGE = 4096;
  public static final int MAX_LOAD_KEYS = 4096;

  /**
   * Keys one signer holds. Any process that reaches the signer can load keys, so this is capped.
   */
  public static final int MAX_KEYS = 131_072;

  /**
   * Connections one signer serves at once. It closes any connection past this, so a request on it
   * fails rather than waits.
   */
  public static final int MAX_CONNECTIONS = 64;

  public static final int SEALED_NONCE_SIZE = 12;
  public static final int SEALED_CIPHERTEXT_SIZE = 48;
  public static final int SEALED_KEY_SIZE =
      PUBLIC_KEY_SIZE + SEALED_NONCE_SIZE + SEALED_CIPHERTEXT_SIZE;

  /** Largest DER trust certificate of {@code LOAD_TRUST}. */
  public static final int MAX_CERTIFICATE_SIZE = 4096;

  /** The AES-256-GCM tag that seals a trust certificate under the data key. */
  public static final int TRUST_TAG_SIZE = 16;

  // Every typed signing request: the key, fork version, genesis validators root and signing root
  private static final int SIGN_REQUEST_COMMON_SIZE =
      PUBLIC_KEY_SIZE + FORK_VERSION_SIZE + ROOT_SIZE + SIGNING_ROOT_SIZE;
  private static final int UINT64_SIZE = 8;
  private static final int CHECKPOINT_SIZE = UINT64_SIZE + ROOT_SIZE;

  private Protocol() {}

  public static String opcodeName(final int opcode) {
    return switch (opcode) {
      case STATUS -> "STATUS";
      case GET_PUBLIC_KEYS -> "GET_PUBLIC_KEYS";
      case SIGN -> "SIGN";
      case SIGN_BLOCK -> "SIGN_BLOCK";
      case SIGN_ATTESTATION -> "SIGN_ATTESTATION";
      case SIGN_OBJECT_ROOT -> "SIGN_OBJECT_ROOT";
      case GET_EVIDENCE -> "GET_EVIDENCE";
      case UNWRAP_DEK -> "UNWRAP_DEK";
      case LOAD_KEYS -> "LOAD_KEYS";
      case LOAD_TRUST -> "LOAD_TRUST";
      default -> "OPCODE_0x" + Integer.toHexString(opcode);
    };
  }

  /**
   * Largest body a request with this opcode can have, or -1 for an unknown opcode. The signer
   * allocates no more than this per connection before it has read the request.
   */
  public static int maxRequestBodySize(final int opcode) {
    return switch (opcode) {
      case STATUS -> 0;
      case GET_PUBLIC_KEYS -> 8; // offset and limit, two Uint32
      case SIGN -> PUBLIC_KEY_SIZE + SIGNING_ROOT_SIZE;
      // slot, proposer index, parent, state and body roots
      case SIGN_BLOCK -> SIGN_REQUEST_COMMON_SIZE + 2 * UINT64_SIZE + 3 * ROOT_SIZE;
      // slot, index, beacon block root, source and target checkpoints
      case SIGN_ATTESTATION ->
          SIGN_REQUEST_COMMON_SIZE + 2 * UINT64_SIZE + ROOT_SIZE + 2 * CHECKPOINT_SIZE;
      // sign type, object root
      case SIGN_OBJECT_ROOT -> SIGN_REQUEST_COMMON_SIZE + 1 + ROOT_SIZE;
      case GET_EVIDENCE -> MAX_NONCE_SIZE;
      case UNWRAP_DEK -> 1 + 4 + MAX_BLOB_SIZE; // format, blob offset, blob
      // last, keys offset, keys
      case LOAD_KEYS -> 1 + 4 + MAX_LOAD_KEYS * SEALED_KEY_SIZE;
      // nonce, tag, certificate offset, certificate
      case LOAD_TRUST -> SEALED_NONCE_SIZE + TRUST_TAG_SIZE + 4 + MAX_CERTIFICATE_SIZE;
      default -> -1;
    };
  }

  public static String resultName(final int result) {
    return switch (result) {
      case OK -> "OK";
      case BAD_REQUEST -> "BAD_REQUEST";
      case INTERNAL_ERROR -> "INTERNAL_ERROR";
      case RESOURCE_UNAVAILABLE -> "RESOURCE_UNAVAILABLE";
      case UNSUPPORTED -> "UNSUPPORTED";
      case INVALID_STATE -> "INVALID_STATE";
      case UNWRAP_FAILED -> "UNWRAP_FAILED";
      case EVIDENCE_FAILED -> "EVIDENCE_FAILED";
      case KEY_LIMIT_REACHED -> "KEY_LIMIT_REACHED";
      case NOT_INITIALIZED -> "NOT_INITIALIZED";
      case TRUST_REJECTED -> "TRUST_REJECTED";
      case UNAUTHORIZED -> "UNAUTHORIZED";
      case SIGNING_ROOT_MISMATCH -> "SIGNING_ROOT_MISMATCH";
      default -> "RESULT_" + result;
    };
  }

  public static String platformName(final int platform) {
    return switch (platform) {
      case PLATFORM_DEV -> "dev";
      case PLATFORM_AWS_NITRO -> "aws-nitro";
      default -> "platform-" + platform;
    };
  }

  /** Parses a platform name as used on command lines: {@code dev} or {@code aws-nitro}. */
  public static int parsePlatform(final String name) {
    return switch (name) {
      case "dev" -> PLATFORM_DEV;
      case "aws-nitro" -> PLATFORM_AWS_NITRO;
      default -> throw new IllegalArgumentException("Unknown platform: " + name);
    };
  }
}
