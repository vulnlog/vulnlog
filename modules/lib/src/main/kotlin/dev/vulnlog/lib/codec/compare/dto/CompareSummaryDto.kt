// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.compare.dto

data class CompareSummaryDto(
    val compared: Int,
    val differing: Int,
)
