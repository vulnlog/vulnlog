// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.codec.report

import dev.vulnlog.lib.core.filter.ResolvedFilter
import dev.vulnlog.lib.model.Tag

/**
 * The [selected] values in the order Vulnlog declares them, not in the order they were requested, so that equal
 * filters read the same in every view of the report.
 */
internal inline fun <reified T : Enum<T>> sortInDeclaredOrder(selected: Set<T>): List<T> =
    enumValues<T>().filter { it in selected }

/** Tags have no declared order, so every view lists them alphabetically. */
internal fun sortTagValues(tags: Set<Tag>): List<String> = tags.map { it.value }.sorted()

internal fun sortTagValues(filter: ResolvedFilter): List<String> = sortTagValues(filter.tags)

/** IDs have no declared order either, so every view lists them alphabetically, as the files spell them. */
internal fun sortVulnIdValues(filter: ResolvedFilter): List<String> = filter.vulnIds.map { it.id }.sorted()

internal fun sortEcosystemValues(filter: ResolvedFilter): List<String> = filter.ecosystems.map { it.value }.sorted()
