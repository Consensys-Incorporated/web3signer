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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.List;

import com.google.common.io.Resources;
import org.junit.jupiter.api.Test;

public class InterchangeImportWithFilterFailureIntegrationTest extends IntegrationTestBase {

  private static final String PUBLIC_KEY =
      "0xb845089a1457f811bfc000588fbb4e713669be8ce060ea6be3c6ece09afc3794106c91ca73acda5e5457122d58723bed";

  @Test
  void filteredImportFailsWhenDataOfFilteredKeyCannotBeImported() throws IOException {
    final String interchange =
        Resources.toString(Resources.getResource("interchange/singleValidBlock.json"), UTF_8)
            .replace("\"slot\": \"12345\"", "\"slot\": \"not a slot\"");

    assertThatThrownBy(
            () ->
                slashingProtectionContext
                    .getSlashingProtection()
                    .importDataWithFilter(
                        new ByteArrayInputStream(interchange.getBytes(UTF_8)), List.of(PUBLIC_KEY)))
        .isInstanceOf(RuntimeException.class)
        .hasMessage("Failed to import database content");
  }

  @Test
  void filteredImportSucceedsForValidData() throws IOException {
    final String interchange =
        Resources.toString(Resources.getResource("interchange/singleValidBlock.json"), UTF_8);

    slashingProtectionContext
        .getSlashingProtection()
        .importDataWithFilter(
            new ByteArrayInputStream(interchange.getBytes(UTF_8)), List.of(PUBLIC_KEY));

    assertThat(findAllBlocks()).hasSize(1);
  }
}
