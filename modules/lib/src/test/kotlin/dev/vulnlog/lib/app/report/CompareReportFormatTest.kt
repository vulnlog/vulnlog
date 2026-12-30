// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app.report

import dev.vulnlog.lib.app.report.CompareReportFormat.JSON
import dev.vulnlog.lib.app.report.CompareReportFormat.TABLE
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

class CompareReportFormatTest :
    FunSpec({

        test("fromToken parses each token in any case, and each format names its file extension") {
            val tokens = listOf("table", "json", "TABLE", "Json")

            val formats = tokens.map(CompareReportFormat::fromToken)

            formats shouldBe listOf(TABLE, JSON, TABLE, JSON)
            formats.map { it.fileExtension } shouldBe listOf("txt", "json", "txt", "json")
        }

        test("fromToken rejects an unknown token and lists the valid ones") {
            val failure = shouldThrow<IllegalArgumentException> { CompareReportFormat.fromToken("yaml") }

            failure.message shouldBe "Unknown compare report format 'yaml'. Valid values: table, json."
        }
    })
