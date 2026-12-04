// Copyright the Vulnlog contributors
// SPDX-License-Identifier: Apache-2.0

package dev.vulnlog.lib.core

import com.github.packageurl.PackageURL
import dev.vulnlog.lib.model.Ecosystem
import dev.vulnlog.lib.model.Purl

fun parsePurl(purl: PackageURL): Purl =
    Purl(
        value = purl.canonicalize(),
        ecosystem = Ecosystem(purl.type.lowercase()),
        namespace = purl.namespace?.takeIf { it.isNotEmpty() },
        name = purl.name,
        version = purl.version?.takeIf { it.isNotEmpty() },
    )
