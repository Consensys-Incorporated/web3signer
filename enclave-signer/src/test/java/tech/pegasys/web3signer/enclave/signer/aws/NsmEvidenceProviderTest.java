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

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.web3signer.enclave.signer.EvidenceProvider.EvidenceException;

import org.junit.jupiter.api.Test;

/**
 * There is no {@code /dev/nsm} outside a Nitro enclave, so these exercise the calls to {@code
 * open}, {@code ioctl} and {@code close} and the reporting of their errno with other files. The
 * decoding of the response is in {@link NsmCborTest}.
 */
class NsmEvidenceProviderTest {
  private static final int ENOENT = 2;

  @Test
  void aDeviceThatDoesNotExistIsReportedWithItsErrno() {
    final NsmEvidenceProvider provider = new NsmEvidenceProvider("/dev/no-such-nsm");

    assertThatThrownBy(() -> provider.evidence(new byte[294], new byte[91], new byte[0]))
        .isExactlyInstanceOf(EvidenceException.class)
        .hasMessage("open /dev/no-such-nsm failed, errno " + ENOENT);
  }

  @Test
  void aDeviceThatDoesNotTakeTheRequestIsReportedWithItsErrno() {
    final NsmEvidenceProvider provider = new NsmEvidenceProvider("/dev/null");

    // ENOTTY on Linux, ENODEV on macOS: what matters is that the errno of the failed call is there
    assertThatThrownBy(() -> provider.evidence(new byte[294], new byte[91], new byte[0]))
        .isExactlyInstanceOf(EvidenceException.class)
        .hasMessageMatching("NSM ioctl failed, errno [1-9][0-9]*");
  }

  @Test
  void aRequestThatDoesNotFitTheDeviceBufferIsRefusedBeforeTheDeviceIsOpened() {
    final NsmEvidenceProvider provider = new NsmEvidenceProvider("/dev/no-such-nsm");

    assertThatThrownBy(() -> provider.evidence(new byte[5000], new byte[91], new byte[0]))
        .isExactlyInstanceOf(EvidenceException.class)
        .hasMessage("NSM request too large");
  }
}
