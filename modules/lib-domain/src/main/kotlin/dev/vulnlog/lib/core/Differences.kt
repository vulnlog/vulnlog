// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core

import dev.vulnlog.lib.model.reporting.Difference

fun Difference.canonical(): String =
    when (this) {
        Difference.MISSING -> "missing"
        Difference.VERDICT -> "verdict"
        Difference.DISPOSITION -> "disposition"
        Difference.FIX -> "fix"
        Difference.ANALYSIS -> "analysis"
    }
