// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.cli.shell

import com.github.ajalt.clikt.testing.test
import io.kotest.core.spec.style.FunSpec
import io.kotest.engine.spec.tempdir
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldBeEmpty
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldEndWith
import io.kotest.matchers.string.shouldNotContain

private const val PROJECT_OPTIONS = "--organization acme --name widget --author alice"

class InitCommandTest :
    FunSpec({

        context("project values") {

            test("writes the values of the long and the short flags") {
                val flags = listOf(PROJECT_OPTIONS, "--org acme -n widget -a alice")

                val results = flags.map { InitCommand().test("$it -o -") }

                results.forEach { result ->
                    result.statusCode shouldBe 0
                    result.stdout shouldContain "organization: acme"
                    result.stdout shouldContain "name: widget"
                    result.stdout shouldContain "author: alice"
                }
            }

            test("adds sample data with --demo") {
                val result = InitCommand().test("--demo -o -")

                result.statusCode shouldBe 0
                result.stdout shouldContain "name: Acme Shop"
                result.stdout shouldContain "id: CVE-2021-44228"
            }
        }

        context("output") {

            test("creates vulnlog.yaml with placeholders when no option is given") {
                val directory = tempdir()

                val result = InitCommand(directory.toPath()).test("")

                result.statusCode shouldBe 0
                result.stdout.shouldBeEmpty()
                result.stderr shouldContain "Created: "
                result.stderr shouldContain "hint: replace the placeholders in project: organization, name, author"
                directory.resolve("vulnlog.yaml").readText() shouldContain "name: My Project"
            }

            test("writes to the file named with -o") {
                val directory = tempdir()
                val output = directory.resolve("acme.vl.yaml")

                val result = InitCommand(directory.toPath()).test("$PROJECT_OPTIONS -o ${output.absolutePath}")

                result.statusCode shouldBe 0
                result.stderr shouldContain "Created: $output"
                result.stderr shouldNotContain "hint:"
                directory.list() shouldBe arrayOf("acme.vl.yaml")
            }

            test("writes only the YAML with -o -") {
                val directory = tempdir()

                val result = InitCommand(directory.toPath()).test("-o -")

                result.statusCode shouldBe 0
                result.stdout shouldContain "name: My Project"
                result.stdout shouldEndWith "vulnerabilities: []\n"
                result.stderr.shouldBeEmpty()
                directory.list() shouldBe emptyArray<String>()
            }

            test("refuses to replace an existing file without --force") {
                val directory = tempdir()
                val existing = directory.resolve("vulnlog.yaml").apply { writeText("existing content") }

                val result = InitCommand(directory.toPath()).test("")

                result.statusCode shouldBe 1
                result.stderr shouldContain "error: the file $existing already exists"
                result.stderr shouldContain "hint: pass --force to replace it"
                existing.readText() shouldBe "existing content"
            }

            test("replaces an existing file with --force") {
                val directory = tempdir()
                val existing = directory.resolve("vulnlog.yaml").apply { writeText("existing content") }

                val result = InitCommand(directory.toPath()).test("--force")

                result.statusCode shouldBe 0
                existing.readText() shouldContain "name: My Project"
            }
        }
    })
