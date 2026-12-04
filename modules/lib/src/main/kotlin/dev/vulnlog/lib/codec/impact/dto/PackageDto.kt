// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.impact.dto

data class PackageDto(
    val purl: String,
    val ecosystem: String,
    /** The name as the ecosystem writes it, for people. Tools should read [purl]. */
    val name: String,
    val version: String?,
)
