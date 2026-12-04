// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.impact.dto

/** Leaves out the reference, as it often points at an internal ticket system readers of the report can't open. */
data class ResolutionDto(
    val release: String,
    /** ISO 8601 date. */
    val at: String?,
    val note: String?,
)
