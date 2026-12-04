// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.model

/**
 * A package URL (PURL), as [value] in canonical form and split into the parts a report shows. The parts never
 * contradict [value], because only the parser builds a PURL from a document.
 */
data class Purl(
    val value: String,
    val ecosystem: Ecosystem,
    val namespace: String?,
    val name: String,
    val version: String?,
)
