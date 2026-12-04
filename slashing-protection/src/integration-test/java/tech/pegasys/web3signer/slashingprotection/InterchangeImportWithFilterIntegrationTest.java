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
package tech.pegasys.web3signer.slashingprotection;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import tech.pegasys.web3signer.slashingprotection.dao.SignedBlock;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.List;
import java.util.Locale;

import com.google.common.io.Resources;
import org.apache.tuweni.units.bigints.UInt64;
import org.junit.jupiter.api.Test;

public class InterchangeImportWithFilterIntegrationTest extends IntegrationTestBase {

  private static final String PUBLIC_KEY =
      "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

  @Test
  void importsDataOfFilteredKeyWrittenInUpperCaseHex() throws IOException {
    final String interchange =
        Resources.toString(Resources.getResource("interchange/singleValidBlock.json"), UTF_8)
            .replace(PUBLIC_KEY, "0x" + PUBLIC_KEY.substring(2).toUpperCase(Locale.ROOT));

    slashingProtectionContext
        .getSlashingProtection()
        .importDataWithFilter(
            new ByteArrayInputStream(interchange.getBytes(UTF_8)), List.of(PUBLIC_KEY));

    final List<SignedBlock> blocksInDb = findAllBlocks();
    assertThat(blocksInDb).hasSize(1);
    assertThat(blocksInDb.get(0).getSlot()).isEqualTo(UInt64.valueOf(12345));
  }

  @Test
  void skipsDataOfKeyNotInFilter() throws IOException {
    final String interchange =
        Resources.toString(Resources.getResource("interchange/singleValidBlock.json"), UTF_8);

    slashingProtectionContext
        .getSlashingProtection()
        .importDataWithFilter(
            new ByteArrayInputStream(interchange.getBytes(UTF_8)),
            List.of(
                "0xa99a76ed7796f7be22d5b7e85deeb7c5677e88e511e0b337618f8c4eb61349b4bf2d153f649f7b53359fe8b94a38e44c"));

    assertThat(findAllBlocks()).isEmpty();
  }
}
