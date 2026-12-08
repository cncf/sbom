$ErrorActionPreference = 'Stop'
# shortcut: only selected static APIs are recognized; expand when broader PowerShell crypto rules are available.
$assets = @{}
$counts = @{ scanned = 0; 'parse-error' = 0; 'too-large' = 0 }
$files = Get-ChildItem -LiteralPath /src -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1' }
foreach ($file in $files) {
    if ($file.LinkType) { throw 'powershell: unexpected source symlink' }
    if ($file.Length -gt 1MB) { $counts['too-large']++; continue }
    $tokens = $null
    $errors = $null
    $tree = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) { $counts['parse-error']++; continue }
    $counts.scanned++
    $nodes = $tree.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst] -or
        $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]
    }, $true)
    foreach ($node in $nodes) {
        $name = $null
        $primitive = 'hash'
        if ($node -is [System.Management.Automation.Language.CommandAst] -and
            $node.GetCommandName() -eq 'Get-FileHash') {
            $elements = $node.CommandElements
            $algorithm = 'SHA256'
            for ($i = 1; $i -lt $elements.Count; $i++) {
                if ($elements[$i] -is [System.Management.Automation.Language.VariableExpressionAst] -and
                    $elements[$i].Splatted) { $algorithm = ''; break }
                if ($elements[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and
                    'Algorithm'.StartsWith($elements[$i].ParameterName, [System.StringComparison]::OrdinalIgnoreCase)) {
                    if ($elements[$i].Argument -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                        $algorithm = $elements[$i].Argument.Value
                    } elseif ($null -eq $elements[$i].Argument -and $i + 1 -lt $elements.Count -and
                        $elements[$i + 1] -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                        $algorithm = $elements[$i + 1].Value
                    } else { $algorithm = '' }
                }
            }
            $name = switch ($algorithm.ToUpperInvariant()) {
                'SHA256' { 'SHA-256' } 'SHA384' { 'SHA-384' } 'SHA512' { 'SHA-512' }
                'SHA1' { 'SHA-1' } 'MD5' { 'MD5' } default { $null }
            }
        } elseif ($node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
            $node.Static -and $node.Member.Value -ieq 'Create' -and $node.Arguments.Count -eq 0 -and
            $node.Expression -is [System.Management.Automation.Language.TypeExpressionAst]) {
            $type = $node.Expression.TypeName.FullName.ToLowerInvariant()
            $name = switch ($type) {
                { $_ -in 'security.cryptography.sha256', 'system.security.cryptography.sha256' } { 'SHA-256' }
                { $_ -in 'security.cryptography.sha384', 'system.security.cryptography.sha384' } { 'SHA-384' }
                { $_ -in 'security.cryptography.sha512', 'system.security.cryptography.sha512' } { 'SHA-512' }
                { $_ -in 'security.cryptography.aes', 'system.security.cryptography.aes' } { 'AES' }
                default { $null }
            }
            if ($name -eq 'AES') { $primitive = 'block-cipher' }
        }
        if ($null -eq $name) { continue }
        if (-not $assets.ContainsKey($name)) {
            $assets[$name] = @{
                type = 'cryptographic-asset'; 'bom-ref' = "algorithm/$name"; name = $name
                cryptoProperties = @{ assetType = 'algorithm'; algorithmProperties = @{ primitive = $primitive } }
                evidence = @{ occurrences = [System.Collections.Generic.List[object]]::new() }
            }
        }
        $path = [System.IO.Path]::GetRelativePath('/src', $file.FullName)
        $assets[$name].evidence.occurrences.Add(@{ location = $path; line = $node.Extent.StartLineNumber })
    }
}
$document = @{
    bomFormat = 'CycloneDX'; specVersion = '1.6'; version = 1
    components = @($assets.Values)
    metadata = @{ properties = @(@{
        name = 'cncf:cbom:powershellFileCounts'; value = ($counts | ConvertTo-Json -Compress)
    }) }
}
$document | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath /out/cbom.json -Encoding utf8NoBOM
