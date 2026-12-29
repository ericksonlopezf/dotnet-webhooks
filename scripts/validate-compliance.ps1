# Copyright (c) Erickson Lopez. MIT License.
[CmdletBinding()]
param (
    [Alias("RootDirectory")]
    [string]$RepoPath = "."
)

& "$PSScriptRoot\verify-compliance.ps1" -RepoPath $RepoPath
exit $LASTEXITCODE
