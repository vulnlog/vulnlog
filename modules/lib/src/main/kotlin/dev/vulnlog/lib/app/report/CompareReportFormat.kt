// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.app.report

enum class CompareReportFormat(
    val token: String,
) {
    TABLE("table"),
    JSON("json"),
}
