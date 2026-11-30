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
package tech.pegasys.web3signer.enclave.signer.aws;

import static java.lang.foreign.MemoryLayout.PathElement.groupElement;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.EvidenceProvider;
import tech.pegasys.web3signer.enclave.signer.Log;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;

/**
 * Evidence from the AWS Nitro Security Module: an attestation document whose public key is the
 * release key, from {@code ioctl} on {@code /dev/nsm} with a CBOR request, through FFM.
 */
public final class NsmEvidenceProvider implements EvidenceProvider {
  private static final String DEVICE = "/dev/nsm";
  private static final int O_RDWR_CLOEXEC = 0x80002;

  /** {@code _IOWR(0x0A, 0, struct nsm_message)}, which is 32 bytes. */
  private static final long NSM_IOCTL_REQUEST = 0xC0200A00L;

  private static final int MAX_REQUEST_SIZE = 0x1000;
  private static final int RESPONSE_SIZE = 0x3000;

  /** {@code struct iovec { void *base; size_t length; }}. */
  private static final StructLayout IOVEC =
      MemoryLayout.structLayout(ADDRESS.withName("base"), JAVA_LONG.withName("length"));

  /** {@code struct nsm_message { struct iovec request; struct iovec response; }}. */
  private static final StructLayout NSM_MESSAGE =
      MemoryLayout.structLayout(IOVEC.withName("request"), IOVEC.withName("response"));

  private static final long REQUEST_BASE =
      NSM_MESSAGE.byteOffset(groupElement("request"), groupElement("base"));
  private static final long REQUEST_LENGTH =
      NSM_MESSAGE.byteOffset(groupElement("request"), groupElement("length"));
  private static final long RESPONSE_BASE =
      NSM_MESSAGE.byteOffset(groupElement("response"), groupElement("base"));

  /** The kernel sets the length of the response in place of its capacity. */
  private static final long RESPONSE_LENGTH =
      NSM_MESSAGE.byteOffset(groupElement("response"), groupElement("length"));

  private static final StructLayout CAPTURE = Linker.Option.captureStateLayout();
  private static final VarHandle ERRNO =
      CAPTURE.varHandle(MemoryLayout.PathElement.groupElement("errno"));

  private final String device;
  private final MethodHandle openHandle;
  private final MethodHandle ioctlHandle;
  private final MethodHandle closeHandle;

  public NsmEvidenceProvider() {
    this(DEVICE);
  }

  /** For tests, which cannot have a {@code /dev/nsm}. */
  NsmEvidenceProvider(final String device) {
    this.device = device;
    final Linker linker = Linker.nativeLinker();
    final Linker.Option errno = Linker.Option.captureCallState("errno");
    // open and ioctl are variadic C functions: the mode of open is not passed, but the call is
    // still marked variadic, as the platform's calling convention for them requires
    openHandle =
        linker.downcallHandle(
            linker.defaultLookup().find("open").orElseThrow(),
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT),
            errno,
            Linker.Option.firstVariadicArg(2));
    ioctlHandle =
        linker.downcallHandle(
            linker.defaultLookup().find("ioctl").orElseThrow(),
            FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_LONG, ADDRESS),
            errno,
            Linker.Option.firstVariadicArg(2));
    closeHandle =
        linker.downcallHandle(
            linker.defaultLookup().find("close").orElseThrow(),
            FunctionDescriptor.of(JAVA_INT, JAVA_INT),
            errno);
  }

  @Override
  public int type() {
    return Protocol.EVIDENCE_AWS_NITRO;
  }

  @Override
  public byte[] evidence(final byte[] releaseKeySpki, final byte[] nonce) throws EvidenceException {
    final byte[] request =
        NsmCbor.attestationRequest(null, nonce.length == 0 ? null : nonce, releaseKeySpki);
    if (request.length > MAX_REQUEST_SIZE) {
      throw new EvidenceException("NSM request too large");
    }
    try {
      return NsmCbor.attestationDocument(exchange(request));
    } catch (final NsmCbor.NsmException e) {
      throw new EvidenceException(e.getMessage());
    }
  }

  /** Sends {@code request} to the device and returns its response, undecoded. */
  private byte[] exchange(final byte[] request) throws EvidenceException {
    try (Arena arena = Arena.ofConfined()) {
      final MemorySegment capture = arena.allocate(CAPTURE);
      final int fd = open(capture, arena);
      if (fd < 0) {
        throw new EvidenceException("open " + device + " failed, errno " + errno(capture));
      }
      try {
        final MemorySegment requestBuffer = arena.allocate(request.length, 8);
        MemorySegment.copy(request, 0, requestBuffer, JAVA_BYTE, 0, request.length);
        final MemorySegment responseBuffer = arena.allocate(RESPONSE_SIZE, 8);
        final MemorySegment message = arena.allocate(NSM_MESSAGE);
        message.set(ADDRESS, REQUEST_BASE, requestBuffer);
        message.set(JAVA_LONG, REQUEST_LENGTH, request.length);
        message.set(ADDRESS, RESPONSE_BASE, responseBuffer);
        message.set(JAVA_LONG, RESPONSE_LENGTH, RESPONSE_SIZE);
        if (ioctl(capture, fd, message) != 0) {
          throw new EvidenceException("NSM ioctl failed, errno " + errno(capture));
        }
        final long length = message.get(JAVA_LONG, RESPONSE_LENGTH);
        if (length <= 0 || length > RESPONSE_SIZE) {
          throw new EvidenceException("NSM response length " + length);
        }
        return responseBuffer.asSlice(0, length).toArray(JAVA_BYTE);
      } finally {
        close(capture, fd);
      }
    }
  }

  // invokeExact throws Throwable: each native call is wrapped here, once

  private int open(final MemorySegment capture, final Arena arena) throws EvidenceException {
    try {
      return (int) openHandle.invokeExact(capture, arena.allocateFrom(device), O_RDWR_CLOEXEC);
    } catch (final Throwable t) {
      throw nativeFailure(t);
    }
  }

  private int ioctl(final MemorySegment capture, final int fd, final MemorySegment message)
      throws EvidenceException {
    try {
      return (int) ioctlHandle.invokeExact(capture, fd, NSM_IOCTL_REQUEST, message);
    } catch (final Throwable t) {
      throw nativeFailure(t);
    }
  }

  /** A failure to close is logged: it must not hide the outcome of the exchange. */
  private void close(final MemorySegment capture, final int fd) {
    try {
      if ((int) closeHandle.invokeExact(capture, fd) != 0) {
        Log.warn("close " + device + " failed, errno " + errno(capture));
      }
    } catch (final Throwable t) {
      Log.warn("close " + device + " failed: " + t.getClass().getName());
    }
  }

  private static EvidenceException nativeFailure(final Throwable t) {
    return new EvidenceException("NSM call failed: " + t.getClass().getName());
  }

  private static int errno(final MemorySegment capture) {
    return (int) ERRNO.get(capture, 0L);
  }
}
