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
package tech.pegasys.web3signer.dsl.utils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** The Web3Signer distribution that {@code installDist} builds. */
public class InstalledDistribution {
  /** The launcher script, relative to the project root. */
  public static final String EXECUTABLE = "build/install/web3signer/bin/web3signer";

  /** The project root; user.dir is either the root or its acceptance-tests directory. */
  public Path projectRoot() {
    final Path userDir = Path.of(System.getProperty("user.dir"));
    for (final Path root : List.of(userDir, userDir.getParent())) {
      if (Files.exists(root.resolve(EXECUTABLE))) {
        return root;
      }
    }
    throw new IllegalStateException(
        EXECUTABLE + " does not exist. Make sure installDist task has been executed");
  }

  public Path executable() {
    return projectRoot().resolve(EXECUTABLE);
  }
}
