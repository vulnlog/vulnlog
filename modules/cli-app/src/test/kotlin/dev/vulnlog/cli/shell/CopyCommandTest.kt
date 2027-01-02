// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.cli.shell

import com.github.ajalt.clikt.testing.test
import dev.vulnlog.lib.fixtures.vulnlogDocument
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain

private val SOURCE_YAML =
    """
    # ${'$'}schema: https://vulnlog.dev/schema/vulnlog-v1.json
    ---
    schemaVersion: "1"

    project:
      organization: Acme Corp
      name: Acme Web App
      author: Acme Corp Security Team

    releases:
      - id: 2.0.0
        published_at: 2026-01-15

    vulnerabilities:

      - id: CVE-2026-1234
        releases: [ 2.0.0 ]
        description: Remote code execution in example-lib
        packages: [ "pkg:npm/example-lib@2.3.0" ]
        reports:
          - reporter: trivy
        analysis: >
          The vulnerable code path is not reachable.
        verdict: not affected
        justification: vulnerable code not in execute path

      - id: CVE-2026-5678
        releases: [ 2.0.0 ]
        description: XSS in other-lib
        packages: [ "pkg:npm/other-lib@1.0.0" ]
        reports:
          - reporter: trivy
        verdict: not affected
        justification: component not present
    """.trimIndent()

private val TARGET_YAML = vulnlogDocument(releaseId = "1.0.0", vulnId = "CVE-2026-0001")

private val EMPTY_RELEASE_TARGET_YAML =
    """
    schemaVersion: "1"

    project:
      organization: Acme Corp
      name: Acme Web App
      author: Acme Corp Security Team

    releases: []

    vulnerabilities: []
    """.trimIndent()

class CopyCommandTest :
    FunSpec({

        context("happy path") {

            test("copies a single entry to a single target") {
                withTempFile(prefix = "source", content = SOURCE_YAML) { source ->
                    withTempFile(prefix = "target", content = TARGET_YAML) { target ->
                        val result =
                            CopyCommand().test(
                                "${source.absolutePath} ${target.absolutePath} --vuln-id CVE-2026-1234",
                            )

                        result.statusCode shouldBe 0
                        result.stderr shouldBe "Copied: 1 entry to ${target.path}\n"

                        val content = target.readText()
                        content shouldContain "CVE-2026-1234"
                        content shouldContain "1.0.0"
                        content shouldNotContain "2.0.0"
                    }
                }
            }

            test("copies a single entry to multiple targets") {
                withTempFile(prefix = "source", content = SOURCE_YAML) { source ->
                    withTempFile(prefix = "target1", content = TARGET_YAML) { target1 ->
                        withTempFile(prefix = "target2", content = TARGET_YAML) { target2 ->
                            val result =
                                CopyCommand().test(
                                    "${source.absolutePath} ${target1.absolutePath} ${target2.absolutePath} " +
                                        "--vuln-id CVE-2026-1234",
                                )

                            result.statusCode shouldBe 0
                            target1.readText() shouldContain "CVE-2026-1234"
                            target2.readText() shouldContain "CVE-2026-1234"
                        }
                    }
                }
            }

            test("copies multiple vuln-ids in one invocation") {
                withTempFile(prefix = "source", content = SOURCE_YAML) { source ->
                    withTempFile(prefix = "target", content = TARGET_YAML) { target ->
                        val result =
                            CopyCommand().test(
                                "${source.absolutePath} ${target.absolutePath} " +
                                    "--vuln-id CVE-2026-1234 --vuln-id CVE-2026-5678",
                            )

                        result.statusCode shouldBe 0
                        val content = target.readText()
                        content shouldContain "CVE-2026-1234"
                        content shouldContain "CVE-2026-5678"
                    }
                }
            }

            test("rewrites copied entry's release to the target's latest published release") {
                withTempFile(prefix = "source", content = SOURCE_YAML) { source ->
                    withTempFile(prefix = "target", content = TARGET_YAML) { target ->
                        CopyCommand().test(
                            "${source.absolutePath} ${target.absolutePath} --vuln-id CVE-2026-1234",
                        )

                        target.readText() shouldContain "releases: [1.0.0]"
                    }
                }
            }

            test("copies with empty releases when the target has no releases") {
                withTempFile(prefix = "source", content = SOURCE_YAML) { source ->
                    withTempFile(prefix = "target", content = EMPTY_RELEASE_TARGET_YAML) { target ->
                        val result =
                            CopyCommand().test(
                                "${source.absolutePath} ${target.absolutePath} --vuln-id CVE-2026-1234",
                            )

                        result.statusCode shouldBe 0
                        val content = target.readText()
                        content shouldContain "CVE-2026-1234"
                        content shouldContain "releases: []"
                        content shouldNotContain "2.0.0"
                    }
                }
            }

            test("merges into a target that already contains the entry") {
                withTempFile(prefix = "source", content = SOURCE_YAML) { source ->
                    val targetWithEntry = TARGET_YAML.replace("CVE-2026-0001", "CVE-2026-1234")
                    withTempFile(prefix = "target", content = targetWithEntry) { target ->
                        val result =
                            CopyCommand().test(
                                "${source.absolutePath} ${target.absolutePath} --vuln-id CVE-2026-1234",
                            )

                        result.statusCode shouldBe 0
                        val content = target.readText()
                        // Existing entry's release was rewritten to the destination's latest release
                        content shouldContain "releases: [1.0.0]"
                        content shouldNotContain "2.0.0"
                        // Only one CVE-2026-1234 entry remains (no duplicate prepended)
                        val occurrences = "CVE-2026-1234".toRegex().findAll(content).count()
                        occurrences shouldBe 1
                    }
                }
            }

            test("rewrites a column-0 target canonically so fmt --check passes") {
                val column0 =
                    """
                    schemaVersion: "1"
                    project:
                      organization: Acme Corp
                      name: Acme Web App
                      author: Acme Corp Security Team
                    releases:
                    - id: 1.0.0
                      published_at: 2026-01-15
                    vulnerabilities: []
                    """.trimIndent() + "\n"
                withTempFile(prefix = "source", content = SOURCE_YAML) { source ->
                    withTempFile(prefix = "target", content = column0) { target ->
                        val result =
                            CopyCommand().test(
                                "${source.absolutePath} ${target.absolutePath} --vuln-id CVE-2026-1234",
                            )

                        result.statusCode shouldBe 0
                        target.readText() shouldContain "CVE-2026-1234"

                        val check = FmtCommand().test("--check ${target.absolutePath}")
                        check.statusCode shouldBe 0
                        check.stderr shouldContain "Unchanged: "
                    }
                }
            }

            test("warns when the target contains YAML comments") {
                val commented = TARGET_YAML.replace("vulnerabilities:", "# audit notes\nvulnerabilities:")
                withTempFile(prefix = "source", content = SOURCE_YAML) { source ->
                    withTempFile(prefix = "target", content = commented) { target ->
                        val result =
                            CopyCommand().test(
                                "${source.absolutePath} ${target.absolutePath} --vuln-id CVE-2026-1234",
                            )

                        result.statusCode shouldBe 0
                        result.stderr shouldContain "contains YAML comments"
                        target.readText() shouldNotContain "# audit notes"
                    }
                }
            }

            test("renders a multi-line source analysis as a literal block in the target") {
                val literalSource =
                    SOURCE_YAML.replace(
                        "analysis: >\n      The vulnerable code path is not reachable.",
                        "analysis: |\n      Affected paths:\n        - decode()\n      None reachable.",
                    )
                withTempFile(prefix = "source", content = literalSource) { source ->
                    withTempFile(prefix = "target", content = TARGET_YAML) { target ->
                        val result =
                            CopyCommand().test(
                                "${source.absolutePath} ${target.absolutePath} --vuln-id CVE-2026-1234",
                            )

                        result.statusCode shouldBe 0
                        target.readText() shouldContain "analysis: |-"
                    }
                }
            }
        }

        context("input validation") {

            test("fails when the source file does not exist") {
                withTempFile(prefix = "target", content = TARGET_YAML) { target ->
                    val result =
                        CopyCommand().test(
                            "/nonexistent/source.vl.yaml ${target.absolutePath} --vuln-id CVE-2026-1234",
                        )

                    result.statusCode shouldBe ExitCode.GENERAL_ERROR.code
                    result.stderr shouldContain "does not exist"
                }
            }

            test("fails when a target file does not exist") {
                withTempFile(prefix = "source", content = SOURCE_YAML) { source ->
                    val result =
                        CopyCommand().test(
                            "${source.absolutePath} /nonexistent/target.vl.yaml --vuln-id CVE-2026-1234",
                        )

                    result.statusCode shouldBe ExitCode.GENERAL_ERROR.code
                    result.stderr shouldContain "does not exist"
                }
            }

            test("fails when the source path is a directory") {
                withTempDir(prefix = "source-dir") { sourceDir ->
                    withTempFile(prefix = "target", content = TARGET_YAML) { target ->
                        val result =
                            CopyCommand().test(
                                "${sourceDir.toAbsolutePath()} ${target.absolutePath} --vuln-id CVE-2026-1234",
                            )

                        result.statusCode shouldBe ExitCode.GENERAL_ERROR.code
                        result.stderr shouldContain "is a directory"
                    }
                }
            }

            test("fails when the source file name does not match the expected pattern") {
                withTempFile(prefix = "source", suffix = ".txt", content = SOURCE_YAML) { source ->
                    withTempFile(prefix = "target", content = TARGET_YAML) { target ->
                        val result =
                            CopyCommand().test(
                                "${source.absolutePath} ${target.absolutePath} --vuln-id CVE-2026-1234",
                            )

                        result.statusCode shouldBe ExitCode.GENERAL_ERROR.code
                        result.stderr shouldContain "File name must be"
                    }
                }
            }

            test("fails when a target file name does not match the expected pattern") {
                withTempFile(prefix = "source", content = SOURCE_YAML) { source ->
                    withTempFile(prefix = "target", suffix = ".txt", content = TARGET_YAML) { target ->
                        val result =
                            CopyCommand().test(
                                "${source.absolutePath} ${target.absolutePath} --vuln-id CVE-2026-1234",
                            )

                        result.statusCode shouldBe ExitCode.GENERAL_ERROR.code
                        result.stderr shouldContain "File name must be"
                    }
                }
            }
        }

        context("argument validation") {

            test("writes no target when one of them does not define a tag of the entry") {
                val source =
                    vulnlogDocument(extraTopLevel = "tags:\n  - id: backend\n", verdictBlock = "    tags: [ backend ]")
                val defining = vulnlogDocument(vulnId = "CVE-2026-0001", extraTopLevel = "tags:\n  - id: backend\n")
                withTempFile(prefix = "source", content = source) { sourceFile ->
                    withTempFile(prefix = "target1", content = defining) { accepting ->
                        withTempFile(prefix = "target2", content = TARGET_YAML) { refusing ->
                            val result =
                                CopyCommand().test(
                                    "${sourceFile.absolutePath} ${accepting.absolutePath} ${refusing.absolutePath} " +
                                        "--vuln-id CVE-2026-1234",
                                )

                            result.statusCode shouldBe ExitCode.GENERAL_ERROR.code
                            result.stderr shouldContain
                                "error: ${refusing.toPath()}: vulnerabilities[CVE-2026-1234].tags[backend]: "
                            accepting.readText() shouldBe defining
                            refusing.readText() shouldBe TARGET_YAML
                        }
                    }
                }
            }

            test("fails when the requested vuln-id is not in the source") {
                withTempFile(prefix = "source", content = SOURCE_YAML) { source ->
                    withTempFile(prefix = "target", content = TARGET_YAML) { target ->
                        val result =
                            CopyCommand().test(
                                "${source.absolutePath} ${target.absolutePath} --vuln-id CVE-9999-0000",
                            )

                        result.statusCode shouldBe ExitCode.GENERAL_ERROR.code
                        result.stderr shouldContain
                            "error: vulnerability IDs not found in ${source.toPath()}: CVE-9999-0000"
                        target.readText() shouldBe TARGET_YAML
                    }
                }
            }
        }
    })
