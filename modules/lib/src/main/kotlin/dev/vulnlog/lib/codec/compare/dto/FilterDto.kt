// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.compare.dto

import com.fasterxml.jackson.annotation.JsonProperty

data class FilterDto(
    val all: Boolean,
    val tags: List<String>,
    @param:JsonProperty("vuln_ids")
    val vulnIds: List<String>,
)
