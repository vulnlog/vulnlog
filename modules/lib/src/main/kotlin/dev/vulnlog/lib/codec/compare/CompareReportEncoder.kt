// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.compare

import dev.vulnlog.lib.core.reporting.CompareReport

object CompareReportEncoder {
    fun encodeToTable(report: CompareReport): String = renderCompareTable(report)
}
