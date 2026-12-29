---
id: GHSA-p3jp-9v83-76w9
project: dotnet
category: http-libraries
published: 2026-11-03
severity: high
cvss: 8.1
affected: Microsoft.DotNet.ILCompiler >= 8.0.0, < 8.0.33; Microsoft.NETCore.App.Runtime.Mono.LLVM.linux-x64 >= 8.0.0, < 8.0.33; Microsoft.NETCore.App.Runtime.Mono.linux-x64 >= 8.0.0, < 8.0.33; Microsoft.NETCore.App.Runtime.linux-x64 >= 8.0.0, < 8.0.33; Microsoft.DotNet.ILCompiler >= 9.0.0, < 9.0.22; Microsoft.NETCore.App.Runtime.NativeAOT.linux-x64 >= 9.0.0, < 9.0.22; Microsoft.NETCore.App.Runtime.linux-x64 >= 9.0.0, < 9.0.22; Microsoft.DotNet.ILCompiler >= 10.0.0, < 10.0.14; Microsoft.NETCore.App.Runtime.NativeAOT.linux-x64 >= 10.0.0, < 10.0.14; Microsoft.NETCore.App.Runtime.linux-x64 >= 10.0.0, < 10.0.14; Microsoft.DotNet.ILCompiler >= 11.0.0-preview.1.26104.118, < 11.0.0-rc.3.26522.148; Microsoft.NETCore.App.Runtime.NativeAOT.linux-x64 >= 11.0.0-preview.1.26104.118, < 11.0.0-rc.3.26522.148; Microsoft.NETCore.App.Runtime.linux-x64 >= 11.0.0-preview.1, < 11.0.0-rc.3.26522.148
fixed: 8.0.33, 9.0.22, 10.0.14, 11.0.0-rc.3.26522.148
class: authentication / authorization bypass
relevance: low
summary: ".NET: A buffer overflow in the Brotli decompression library bundled with .NET could let an unauthenticated attacker read or corrupt process memory"
---

# GHSA-p3jp-9v83-76w9: A buffer overflow in the Brotli decompression library bundled with .NET could let an unauthenticated attacker read or corrupt process memory

## What happened
Microsoft's advisory for .NET (Microsoft.DotNet.ILCompiler) reports: a buffer overflow in the Brotli decompression library bundled with .NET could let an unauthenticated attacker read or corrupt process memory. Affected (runtime packages, linux-x64 shown): Microsoft.DotNet.ILCompiler >= 8.0.0, < 8.0.33; Microsoft.NETCore.App.Runtime.Mono.LLVM.linux-x64 >= 8.0.0, < 8.0.33; Microsoft.NETCore.App.Runtime.Mono.linux-x64 >= 8.0.0, < 8.0.33; Microsoft.NETCore.App.Runtime.linux-x64 >= 8.0.0, < 8.0.33; Microsoft.DotNet.ILCompiler >= 9.0.0, < 9.0.22; Microsoft.NETCore.App.Runtime.NativeAOT.linux-x64 >= 9.0.0, < 9.0.22; Microsoft.NETCore.App.Runtime.linux-x64 >= 9.0.0, < 9.0.22; Microsoft.DotNet.ILCompiler >= 10.0.0, < 10.0.14; Microsoft.NETCore.App.Runtime.NativeAOT.linux-x64 >= 10.0.0, < 10.0.14; Microsoft.NETCore.App.Runtime.linux-x64 >= 10.0.0, < 10.0.14; Microsoft.DotNet.ILCompiler >= 11.0.0-preview.1.26104.118, < 11.0.0-rc.3.26522.148; Microsoft.NETCore.App.Runtime.NativeAOT.linux-x64 >= 11.0.0-preview.1.26104.118, < 11.0.0-rc.3.26522.148; Microsoft.NETCore.App.Runtime.linux-x64 >= 11.0.0-preview.1, < 11.0.0-rc.3.26522.148. Fixed in 8.0.33, 9.0.22, 10.0.14, 11.0.0-rc.3.26522.148. Flaws of this kind can let an attacker skip an authentication or authorization step, or leak credentials to the wrong party.

## Relevance to nauth
nauth is an authentication proxy, so auth-bypass classes in other HTTP stacks are useful review prompts, but it shares no code with this project.

## References
- https://github.com/advisories/GHSA-p3jp-9v83-76w9
