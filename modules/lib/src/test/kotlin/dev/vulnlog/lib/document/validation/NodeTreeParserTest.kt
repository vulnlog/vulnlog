// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.document.validation

import dev.vulnlog.lib.finding.FailureLocation
import dev.vulnlog.lib.finding.ParseFailure
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

class NodeTreeParserTest :
    FunSpec({

        context("duplicate keys") {

            test("a repeated top-level key is rejected, naming the lines of all its occurrences") {
                val content =
                    """
                    vulnerabilities:
                      - id: CVE-2021-44228
                    vulnerabilities:
                      - id: CVE-2022-42889
                    """.trimIndent()

                val result = parseToNodeTree(content)

                result.shouldBeInstanceOf<NodeTreeResult.Rejected>().problems shouldBe
                    listOf(
                        ParseFailure(
                            message = "Duplicate key 'vulnerabilities' on lines 1, 3",
                            path = "vulnerabilities",
                            location = FailureLocation(1, 1),
                        ),
                    )
            }

            test("every repeated nested key is reported with its entry path") {
                val content =
                    """
                    project:
                      name: Acme Shop
                      name: Acme Store
                    vulnerabilities:
                      - id: CVE-2021-44228
                        releases: [1.0.0]
                        releases: [2.0.0]
                    """.trimIndent()

                val result = parseToNodeTree(content)

                result.shouldBeInstanceOf<NodeTreeResult.Rejected>().problems.map { it.path } shouldBe
                    listOf("project.name", "vulnerabilities[CVE-2021-44228].releases")
            }

            test("the same key in sibling mappings is no duplicate") {
                val content =
                    """
                    vulnerabilities:
                      - id: CVE-2021-44228
                      - id: CVE-2022-42889
                    """.trimIndent()

                val result = parseToNodeTree(content)

                result.shouldBeInstanceOf<NodeTreeResult.Valid>()
            }
        }
    })
