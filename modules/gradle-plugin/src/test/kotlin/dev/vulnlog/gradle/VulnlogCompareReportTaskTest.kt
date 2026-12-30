// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.gradle

import dev.vulnlog.lib.fixtures.changelogDocument
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import org.gradle.testkit.runner.TaskOutcome
import java.io.File

private val OLD_LINE = changelogDocument()
private val NEW_LINE = changelogDocument().replace("severity: low", "severity: medium")

private fun createProject(
    compareSettings: String = "",
    new: String = NEW_LINE,
): File =
    gradleProject(
        buildFile(
            """
            vulnlog {
                files.from("old.vl.yaml", "new.vl.yaml")
                report {
                    compare {
                        $compareSettings
                    }
                }
            }
            """.trimIndent(),
        ),
        "old.vl.yaml" to OLD_LINE,
        "new.vl.yaml" to new,
    )

class VulnlogCompareReportTaskTest :
    FunSpec({

        test("writes the differences as a table to the default output file") {
            val dir = createProject()

            val result = runner(dir, "vulnlogCompareReport").build()

            result.task(":vulnlogCompareReport")?.outcome shouldBe TaskOutcome.SUCCESS
            result.output shouldContain "Wrote: "
            dir.resolve("build/vulnlog/vulnlog-compare-report.txt").readText() shouldBe
                """
                ID             old.vl.yaml  new.vl.yaml  Difference
                CVE-2026-3333  accepted     accepted     verdict

                3 vulnerabilities compared, 1 differs

                """.trimIndent()
        }

        test("names the default output file after the format") {
            val dir = createProject("""format = "json"""")

            runner(dir, "vulnlogCompareReport").build()

            val report = dir.resolve("build/vulnlog/vulnlog-compare-report.json").readText()
            report shouldContain "\"differences\" : [ \"verdict\" ]"
        }

        test("lists all selected vulnerabilities in the configured output file") {
            val dir =
                createProject(
                    """
                    all = true
                    vulnIds = setOf("CVE-2026-1111")
                    outputFile = layout.projectDirectory.file("compare.txt")
                    """.trimIndent(),
                )

            runner(dir, "vulnlogCompareReport").build()

            val report = dir.resolve("compare.txt").readText()
            report shouldContain "CVE-2026-1111"
            report shouldNotContain "CVE-2026-3333"
        }

        test("skips the task when nothing changed") {
            val dir = createProject()
            runner(dir, "vulnlogCompareReport").build()

            val result = runner(dir, "vulnlogCompareReport").build()

            result.task(":vulnlogCompareReport")?.outcome shouldBe TaskOutcome.UP_TO_DATE
        }

        test("fails on a tag no file defines") {
            val dir = createProject("""tags = setOf("web")""")

            val result = runner(dir, "vulnlogCompareReport").buildAndFail()

            result.output shouldContain "Tag not found: web"
        }

        test("fails when the files have different project metadata") {
            val dir = createProject(new = changelogDocument(projectName = "Other App"))

            val result = runner(dir, "vulnlogCompareReport").buildAndFail()

            result.output shouldContain "must share the same project metadata"
        }

        test("fails with a single file") {
            val dir =
                gradleProject(buildFile("""vulnlog { files.from("old.vl.yaml") }"""), "old.vl.yaml" to OLD_LINE)

            val result = runner(dir, "vulnlogCompareReport").buildAndFail()

            result.output shouldContain "vulnlogCompareReport needs at least two Vulnlog files"
        }
    })
