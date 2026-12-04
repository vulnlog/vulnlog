// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.model

/** The PURL type, such as maven or npm. Any type is kept, so a PURL of a new package manager keeps its ecosystem. */
@JvmInline
value class Ecosystem(
    val value: String,
)
