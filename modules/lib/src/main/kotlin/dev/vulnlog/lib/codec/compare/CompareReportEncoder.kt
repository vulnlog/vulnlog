// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.compare

import dev.vulnlog.lib.codec.report.writeReportJson
import dev.vulnlog.lib.core.reporting.CompareReport

object CompareReportEncoder {
    fun encodeToJson(report: CompareReport): String = writeReportJson(CompareReportMapper.toDto(report))

    fun encodeToTable(report: CompareReport): String = renderCompareTable(report)
}
