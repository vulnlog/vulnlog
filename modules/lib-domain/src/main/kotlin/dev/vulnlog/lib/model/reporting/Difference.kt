// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.model.reporting

/** The reports list the differences in this order. */
enum class Difference {
    MISSING,

    /** Includes the severity and the justification. */
    VERDICT,

    DISPOSITION,

    /** Only whether there is a fix. Each release line has its own release for it. */
    FIX,

    ANALYSIS,
}
