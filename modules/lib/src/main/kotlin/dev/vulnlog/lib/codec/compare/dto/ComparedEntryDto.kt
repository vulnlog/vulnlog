// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.compare.dto

import com.fasterxml.jackson.annotation.JsonProperty

data class ComparedEntryDto(
    @param:JsonProperty("primary_id")
    val primaryId: String,
    val state: String,
    val verdict: String?,
    val severity: String?,
    val justification: String?,
    val disposition: String?,
    @param:JsonProperty("fixed_in")
    val fixedIn: String?,
    val analysis: String?,
)
