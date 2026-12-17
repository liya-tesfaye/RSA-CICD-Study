
$records = Import-Csv ".\results\pilot-history-check.csv"

$manifest = @()

foreach ($record in $records) {

    $repo = $record.Repository
    $date = $record.Snapshot
    $commit = $record.Commit

    Write-Host "`nExtracting $repo - $date" -ForegroundColor Cyan

    if ($commit -eq "NOT FOUND" -or !$record.WorkflowPaths) {
        continue
    }

    $repoPath = ".\repos\$repo"

    $paths = $record.WorkflowPaths -split ";"

    foreach ($path in $paths) {

        $destination = ".\data\workflow_snapshots\$repo\$date\$path"

        $directory = Split-Path $destination -Parent

        New-Item -ItemType Directory -Force -Path $directory |
            Out-Null

        $spec = "${commit}:$path"

        $content = & git -C $repoPath show $spec 2>$null

        if ($LASTEXITCODE -eq 0) {

            $content | Set-Content -Path $destination -Encoding utf8

            $status = "EXTRACTED"

            Write-Host "  SUCCESS: $path" -ForegroundColor Green
        }
        else {

            $status = "FAILED"

            Write-Host "  FAILED: $path" -ForegroundColor Red
        }

        $manifest += [PSCustomObject]@{
            Repository = $repo
            Snapshot = $date
            Commit = $commit
            Workflow = $path
            ExtractedFile = $destination
            Status = $status
        }
    }
}

$manifest | Export-Csv `
    ".\results\extraction-manifest.csv" `
    -NoTypeInformation

Write-Host "`nExtraction completed." -ForegroundColor Green

$manifest | Group-Object Status | Format-Table Name, Count

Write-Host "Manifest saved to results\extraction-manifest.csv"
