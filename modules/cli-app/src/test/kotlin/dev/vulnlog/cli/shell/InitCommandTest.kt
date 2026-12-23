// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.cli.shell

import com.github.ajalt.clikt.testing.test
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain

private const val REQUIRED_OPTIONS = "--organization acme --name widget --author alice"

class InitCommandTest :
    FunSpec({

        context("happy path") {

            test("writes YAML to stdout when no output is specified") {
                val result = InitCommand().test(REQUIRED_OPTIONS)

                result.statusCode shouldBe 0
                result.stdout shouldContain "schemaVersion:"
                result.stdout shouldContain "organization:"
                result.stdout shouldContain "acme"
            }

            test("writes YAML to stdout with explicit -o -") {
                val result = InitCommand().test("$REQUIRED_OPTIONS -o -")

                result.statusCode shouldBe 0
                result.stdout shouldContain "schemaVersion:"
                result.stdout shouldContain "acme"
            }

            test("accepts the short flags") {
                val result = InitCommand().test("--org acme -n widget -a alice")

                result.statusCode shouldBe 0
                result.stdout shouldContain "organization: acme"
                result.stdout shouldContain "name: widget"
                result.stdout shouldContain "author: alice"
            }

            test("does not print a status message when writing to stdout") {
                val result = InitCommand().test(REQUIRED_OPTIONS)

                result.statusCode shouldBe 0
                result.stdout shouldNotContain "Created: "
            }

            test("writes YAML to a file when -o path is specified") {
                withTempFile(prefix = "vulnlog-init", suffix = ".yaml") { output ->
                    output.delete()
                    val result =
                        InitCommand().test(
                            listOf(
                                "--organization",
                                "acme",
                                "--name",
                                "widget",
                                "--author",
                                "alice",
                                "-o",
                                output.absolutePath,
                            ),
                        )

                    result.statusCode shouldBe 0
                    result.stderr shouldContain "Created: "
                    output.readText() shouldContain "acme"
                }
            }

            test("refuses to overwrite existing file without --force") {
                withTempFile(prefix = "vulnlog-init", suffix = ".yaml") { output ->
                    output.writeText("existing content")
                    val result =
                        InitCommand().test(
                            listOf(
                                "--organization",
                                "acme",
                                "--name",
                                "widget",
                                "--author",
                                "alice",
                                "-o",
                                output.absolutePath,
                            ),
                        )

                    result.statusCode shouldBe 1
                    result.stderr shouldContain "error: the file ${output.toPath()} already exists"
                    result.stderr shouldContain "hint: pass --force to replace it"
                    output.readText() shouldBe "existing content"
                }
            }

            test("overwrites existing file when --force is passed") {
                withTempFile(prefix = "vulnlog-init", suffix = ".yaml") { output ->
                    output.writeText("existing content")
                    val result =
                        InitCommand().test(
                            listOf(
                                "--organization",
                                "acme",
                                "--name",
                                "widget",
                                "--author",
                                "alice",
                                "-o",
                                output.absolutePath,
                                "--force",
                            ),
                        )

                    result.statusCode shouldBe 0
                    result.stderr shouldContain "Created: "
                    output.readText() shouldContain "acme"
                }
            }
        }

        context("argument validation") {

            test("fails when no options are provided") {
                val result = InitCommand().test("")

                result.statusCode shouldBe 1
                result.stderr shouldContain "missing"
            }

            test("fails when --organization is missing") {
                val result = InitCommand().test("--name widget --author alice")

                result.statusCode shouldBe 1
                result.stderr shouldContain "--organization"
            }

            test("fails when --name is missing") {
                val result = InitCommand().test("--organization acme --author alice")

                result.statusCode shouldBe 1
                result.stderr shouldContain "--name"
            }

            test("fails when --author is missing") {
                val result = InitCommand().test("--organization acme --name widget")

                result.statusCode shouldBe 1
                result.stderr shouldContain "--author"
            }
        }
    })
