# Fetches EASTL (BSD-3, electronicarts/EASTL) and EABase at the commits EASTL's CMakeLists pins, into dap\build\eastl
# and dap\build\eabase. The EASTL fixture and its EASTL.natvis are used by dap_autotest.py; nothing is vendored in this repo.
$ErrorActionPreference = "Stop"
$build = Join-Path $PSScriptRoot "..\build"

function Fetch-Pinned($name, $url, $sha, $probe)
{
    $dir = Join-Path $build $name
    if (Test-Path (Join-Path $dir $probe)) { return }
    New-Item -ItemType Directory -Force $dir | Out-Null
    git -C $dir init -q
    git -C $dir remote add origin $url
    git -C $dir fetch -q --depth 1 origin $sha
    git -C $dir checkout -q FETCH_HEAD
    if (-not (Test-Path (Join-Path $dir $probe))) { throw "$name fetch failed" }
}

Fetch-Pinned "eastl" "https://github.com/electronicarts/EASTL.git" "e323f67e5d93fdadcd44f7998069d804697b1945" "doc\EASTL.natvis"
Fetch-Pinned "eabase" "https://github.com/electronicarts/EABase.git" "0699a15efdfd20b6cecf02153bfa5663decb653c" "include\Common\EABase\eabase.h"
