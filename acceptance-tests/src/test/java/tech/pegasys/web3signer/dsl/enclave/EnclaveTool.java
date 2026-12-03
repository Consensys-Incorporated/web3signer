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
package tech.pegasys.web3signer.dsl.enclave;

import tech.pegasys.web3signer.dsl.utils.InstalledDistribution;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Runs {@code web3signer enclave <command>} from the installed distribution, as an operator would.
 * Run outside the {@code acceptanceTest} task, it uses whatever {@code installDist} last built.
 */
public class EnclaveTool {
  private static final long TIMEOUT_SECONDS = 60;

  private final InstalledDistribution distribution = new InstalledDistribution();
  private final Path workDirectory;

  /** {@code workDirectory} holds the captured output of each run. */
  public EnclaveTool(final Path workDirectory) {
    this.workDirectory = workDirectory;
  }

  public record Result(int exitCode, String stdout, String stderr) {}

  public Result seal(final String... args) {
    return run("seal", args);
  }

  public Result provision(final String... args) {
    return run("provision", args);
  }

  public Result status(final String... args) {
    return run("status", args);
  }

  private Result run(final String command, final String... args) {
    final List<String> commandLine =
        new ArrayList<>(List.of(distribution.executable().toString(), "enclave", command));
    commandLine.addAll(List.of(args));
    Process process = null;
    try {
      final Path stdout = Files.createTempFile(workDirectory, command, ".out");
      final Path stderr = Files.createTempFile(workDirectory, command, ".err");
      process =
          new ProcessBuilder(commandLine)
              .redirectOutput(stdout.toFile())
              .redirectError(stderr.toFile())
              .start();
      if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
        process.destroyForcibly().waitFor();
        throw new IllegalStateException(
            "enclave "
                + command
                + " did not finish in "
                + TIMEOUT_SECONDS
                + " seconds. stdout: "
                + Files.readString(stdout)
                + " stderr: "
                + Files.readString(stderr));
      }
      return new Result(process.exitValue(), Files.readString(stdout), Files.readString(stderr));
    } catch (final IOException e) {
      throw new UncheckedIOException(e);
    } catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    } finally {
      // e.g. a run cancelled from the IDE, which would otherwise leave the command running
      if (process != null && process.isAlive()) {
        process.destroyForcibly();
      }
    }
  }
}
