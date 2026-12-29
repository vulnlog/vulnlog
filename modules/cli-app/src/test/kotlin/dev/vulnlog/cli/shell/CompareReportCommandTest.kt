// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.cli.shell

import com.github.ajalt.clikt.testing.CliktCommandTestResult
import com.github.ajalt.clikt.testing.test
import dev.vulnlog.lib.fixtures.changelogDocument
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.string.shouldStartWith
import kotlin.io.path.writeText

private val OLD_LINE = changelogDocument()
private val NEW_LINE = changelogDocument().replace("severity: low", "severity: medium")

private fun runCompare(
    options: String = "",
    old: String = OLD_LINE,
    new: String = NEW_LINE,
): CliktCommandTestResult =
    withTempDir { dir ->
        val files = listOf("old.vl.yaml" to old, "new.vl.yaml" to new)
        val paths = files.map { (name, content) -> dir.resolve(name).also { it.writeText(content) } }
        CompareReportCommand().test("${paths.joinToString(" ")} $options")
    }

class CompareReportCommandTest :
    FunSpec({

        test("prints the vulnerabilities that differ as a table and exits with success") {
            val result = runCompare()

            result.statusCode shouldBe 0
            result.stderr shouldBe ""
            result.stdout shouldBe
                """
                ID             old.vl.yaml  new.vl.yaml  Difference
                CVE-2026-3333  accepted     accepted     verdict

                3 vulnerabilities compared, 1 differs

                """.trimIndent()
        }

        test("--all lists every vulnerability") {
            val result = runCompare("--all")

            result.statusCode shouldBe 0
            result.stdout shouldContain "CVE-2026-1111  resolved in 1.1.0  resolved in 1.1.0"
        }

        test("--format json prints a JSON document") {
            val result = runCompare("--format json")

            result.statusCode shouldBe 0
            result.stdout shouldStartWith "{"
            result.stdout shouldContain "\"differences\" : [ \"verdict\" ]"
        }

        test("--vuln-id selects by an alias, repeatable") {
            val result = runCompare("--all --vuln-id GHSA-aaaa-bbbb-cccc --vuln-id CVE-2026-3333")

            result.statusCode shouldBe 0
            result.stdout shouldContain "CVE-2026-2222"
            result.stdout shouldContain "CVE-2026-3333"
            result.stdout shouldNotContain "CVE-2026-1111"
        }

        test("rejects a tag no file defines") {
            val result = runCompare("--tag web")

            result.statusCode shouldBe 5
            result.stdout shouldBe ""
            result.stderr shouldContain "Tag not found: web"
        }

        test("refuses files of different projects") {
            val result = runCompare(new = changelogDocument(projectName = "Other App"))

            result.statusCode shouldBe 2
            result.stderr shouldContain "must share the same project metadata"
        }

        test("needs at least two files") {
            withTempFile(content = OLD_LINE) { input ->
                val result = CompareReportCommand().test(input.absolutePath)

                result.statusCode shouldBe 1
                result.stderr shouldContain "Pass at least two files to compare."
            }
        }
    })
