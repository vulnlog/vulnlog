// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app

import dev.vulnlog.lib.document.InputDocument
import dev.vulnlog.lib.fixtures.ValidationDocuments
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe

private val DOCUMENT = InputDocument(ValidationDocuments.CLEAN, "a.vl.yaml")

class EditErrorTest :
    FunSpec({

        test("finds nothing in a valid result, and warnings do not count") {
            val contents = listOf(ValidationDocuments.CLEAN, ValidationDocuments.ANALYZED_BEFORE_REPORTED)

            val errors = contents.flatMap { content -> findEditErrors(DOCUMENT, content) }

            errors.shouldBeEmpty()
        }

        test("finds what the domain rules reject") {
            val errors = findEditErrors(DOCUMENT, ValidationDocuments.DANGLING_RELEASE)

            errors shouldBe
                listOf(
                    EditError(
                        "vulnerabilities[CVE-2026-1234].releases",
                        "References undefined release '9.9.9'. Defined releases: 1.0.0",
                    ),
                )
        }

        test("finds what has no domain representation") {
            val errors = findEditErrors(DOCUMENT, ValidationDocuments.UNMAPPABLE_VULN_ID)

            errors shouldBe
                listOf(
                    EditError(
                        "vulnerabilities[UNKNOWN-2026-1234].id",
                        "Unsupported vulnerability ID: UNKNOWN-2026-1234",
                    ),
                )
        }
    })
