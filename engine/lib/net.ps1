# Network helpers: which addresses count as "inside" the team network, and IPv4 range math for firewall rules.

function ConvertTo-BwIpNum([string]$Ip) {
    $b = ([Net.IPAddress]::Parse($Ip)).GetAddressBytes()
    [uint32](([uint32]$b[0] -shl 24) -bor ([uint32]$b[1] -shl 16) -bor ([uint32]$b[2] -shl 8) -bor [uint32]$b[3])
}

function ConvertFrom-BwIpNum([uint32]$N) { "{0}.{1}.{2}.{3}" -f (($N -shr 24) -band 255), (($N -shr 16) -band 255), (($N -shr 8) -band 255), ($N -band 255) }

function ConvertTo-BwRange([string]$Cidr) {
    # 10.0.0.0/8 -> @{ lo; hi } as uint32. A bare address is a /32.
    $ip, $len = $Cidr -split '/'
    $len = if ($len) { [int]$len } else { 32 }
    $n = ConvertTo-BwIpNum $ip
    $size = [uint64][math]::Pow(2, 32 - $len)
    $lo = [uint64]$n - ([uint64]$n % $size)
    @{ lo = [uint32]$lo; hi = [uint32]($lo + $size - 1) }
}

function Get-BwInternalNets($Ctx) {
    # profile.network.internalSubnets wins; otherwise the subnets this DC is directly attached to, plus the DC's own addresses.
    if (!$Ctx) { $Ctx = Get-BwContext }
    $p = $Ctx.Profile
    $nets = @()
    if ($p.network -and @($p.network.internalSubnets).Count) { $nets = @($p.network.internalSubnets) }
    else {
        foreach ($a in @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' })) {
            $r = ConvertTo-BwRange "$($a.IPAddress)/$($a.PrefixLength)"
            $nets += "$(ConvertFrom-BwIpNum $r.lo)/$($a.PrefixLength)"
        }
    }
    $nets += @($p.dc.internalIp, $p.dc.publicIp | Where-Object { $_ } | ForEach-Object { "$_/32" })
    @($nets | Where-Object { $_ } | Select-Object -Unique)
}

function Test-BwIpInternal([string]$Ip, $Nets) {
    $Ip = $Ip -replace '^::ffff:'
    if ($Ip -match '^(127\.|0\.0\.0\.0$)' -or $Ip -in '::1', '::') { return $true }
    if ($Ip -match ':') {
        if ($null -eq $script:BwOwnV6) { $script:BwOwnV6 = @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)" }) }
        return ($Ip -match '^(?i)fe80:') -or ($script:BwOwnV6 -contains $Ip)
    }
    try { $n = ConvertTo-BwIpNum $Ip } catch { return $false }
    foreach ($c in @($Nets)) { $r = ConvertTo-BwRange $c; if ($n -ge $r.lo -and $n -le $r.hi) { return $true } }
    $false
}

function Get-BwExternalRanges($Nets) {
    # Complement of the internal subnets (and loopback), as firewall RemoteAddress ranges. IPv6 is all but loopback and link-local.
    $in = @(@($Nets) + '127.0.0.0/8' | ForEach-Object { ConvertTo-BwRange $_ } | Sort-Object { $_.lo })
    $out = @(); $next = [uint64]0
    foreach ($r in $in) {
        if ([uint64]$r.lo -gt $next) { $out += "$(ConvertFrom-BwIpNum ([uint32]$next))-$(ConvertFrom-BwIpNum ([uint32]([uint64]$r.lo - 1)))" }
        if ([uint64]$r.hi + 1 -gt $next) { $next = [uint64]$r.hi + 1 }
    }
    if ($next -le [uint64][uint32]::MaxValue) { $out += "$(ConvertFrom-BwIpNum ([uint32]$next))-255.255.255.255" }
    $out + @('::2-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'fec0::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
}

function Get-BwFileTrust([string]$Path, $Cache) {
    # 'trusted' = Microsoft/VMware/Broadcom signed. Cached by path + last write time.
    if (!$Path -or !(Test-Path -LiteralPath $Path -PathType Leaf)) { return 'unknown' }
    $key = "$Path|$((Get-Item -LiteralPath $Path).LastWriteTimeUtc.Ticks)".ToLower()
    if ($Cache -and $Cache.ContainsKey($key)) { return $Cache[$key] }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    $v = if ($sig.Status -eq 'Valid' -and "$($sig.SignerCertificate.Subject)" -match 'O=(Microsoft Corporation|Microsoft Windows|VMware, Inc\.|Broadcom Inc\.)') { 'trusted' } elseif ($sig.Status -eq 'Valid') { 'signed' } else { 'unsigned' }
    if ($Cache) { $Cache[$key] = $v }
    $v
}

function Get-BwAddrKey($List) {
    # Firewall stores 10.0.0.0/24 as 10.0.0.0/255.255.255.0 and /32 as a bare address; normalise to sorted lo-hi ranges.
    $out = foreach ($a in @($List)) {
        $s = "$a".Trim()
        if (!$s -or $s -match ':' -or $s -match '^[A-Za-z]') { $s.ToLower(); continue }
        if ($s -match '-') { $s; continue }
        $ip, $m = $s -split '/'
        if (!$m) { $m = '32' } elseif ($m -match '\.') { $bits = 0; foreach ($o in ($m -split '\.')) { $bits += ([Convert]::ToString([int]$o, 2) -replace '0').Length }; $m = "$bits" }
        $r = ConvertTo-BwRange "$ip/$m"; "$(ConvertFrom-BwIpNum $r.lo)-$(ConvertFrom-BwIpNum $r.hi)"
    }
    (@($out) | Sort-Object) -join ','
}
