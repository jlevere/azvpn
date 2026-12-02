# Run elevated with the packaged openvpn.exe. All certificates use a unique test issuer.
param([Parameter(Mandatory)][string]$OpenVpn)
$ErrorActionPreference = 'Stop'
$OpenVpn = (Resolve-Path $OpenVpn).Path
$runId = [guid]::NewGuid().ToString('N')
$dir = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) "azvpn-cert-$runId"))
$created = @()
$processes = @()

function New-PortListener {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    return $listener
}

function Start-Peer($options, $certEnvironment) {
    $ctl = New-PortListener
    try {
        $start = [Diagnostics.ProcessStartInfo]::new($OpenVpn)
        $start.UseShellExecute = $false
        $start.WorkingDirectory = $dir.FullName
        foreach ($arg in $options + @('--log', ('peer-'+$ctl.LocalEndpoint.Port+'.log'), '--dev','null','--route-noexec','--ifconfig-noexec',
                  '--management','127.0.0.1', $ctl.LocalEndpoint.Port.ToString(),
                  '--management-client','--management-hold','--verb','4')) {
            $start.ArgumentList.Add($arg)
        }
        foreach ($name in $certEnvironment.Keys) { $start.Environment[$name] = $certEnvironment[$name] }
        $proc = [Diagnostics.Process]::Start($start)
        $script:processes += $proc
        $accept = $ctl.AcceptTcpClientAsync()
        if (!$accept.Wait(8000)) { throw "Management attach timed out (process exited: $($proc.HasExited))" }
        $stream = $accept.Result.GetStream()
        $writer = [IO.StreamWriter]::new($stream)
        $writer.AutoFlush = $true
        $peer = @{proc=$proc; socket=$accept.Result; reader=[IO.StreamReader]::new($stream)}
        foreach ($cmd in 'state on','log on','hold off') {
            $writer.WriteLine($cmd)
            Wait-Management $peer '^SUCCESS:'
        }
        $writer.WriteLine('hold release')
        return $peer
    } finally { $ctl.Stop() }
}

function Wait-Management($peer, $pattern) {
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    $last = ""
    while ($true) {
        $line = $peer.reader.ReadLineAsync()
        $left = [int]($deadline - [DateTime]::UtcNow).TotalMilliseconds
        if ($left -le 0 -or !$line.Wait($left)) { throw "Timed out waiting for $pattern; last management line: $last" }
        $msg = $line.Result
        $last = $msg
        if ($msg -match "ERROR|Error|WARNING|fatal|Need |Listen|TCP connection") { Write-Host $msg }
        if ($msg -match $pattern) { return }
        if ($null -eq $msg -or $msg.StartsWith('>FATAL:')) { throw "Peer exited before $pattern ($msg)" }
    }
}

try {
    $ca = New-SelfSignedCertificate -Type Custom -Subject "CN=azvpn-test-$runId" -KeyUsage CertSign -TextExtension '2.5.29.19={critical}{text}ca=1' -CertStoreLocation Cert:\CurrentUser\My
    $created += $ca
    $server = New-SelfSignedCertificate -Type Custom -Subject "CN=server-$runId" -Signer $ca -KeyUsage DigitalSignature -TextExtension '2.5.29.37={text}1.3.6.1.5.5.7.3.1' -KeyExportPolicy Exportable -CertStoreLocation Cert:\CurrentUser\My
    $created += $server
    $pw = [guid]::NewGuid().ToString('N')
    Export-PfxCertificate -Cert $server -FilePath (Join-Path $dir 'server.p12') -Password (ConvertTo-SecureString $pw -AsPlainText -Force) | Out-Null
    [IO.File]::WriteAllText((Join-Path $dir 'pass'), $pw)
    [IO.File]::WriteAllText((Join-Path $dir 'ca.pem'), "-----BEGIN CERTIFICATE-----`n$([Convert]::ToBase64String($ca.RawData,[Base64FormattingOptions]::InsertLineBreaks))`n-----END CERTIFICATE-----")
    foreach ($store in 'CurrentUser','LocalMachine') {
        $leaf = New-SelfSignedCertificate -Type Custom -Subject "CN=$store-$runId" -Signer $ca -KeyUsage DigitalSignature -TextExtension '2.5.29.37={text}1.3.6.1.5.5.7.3.2' -KeyExportPolicy NonExportable -CertStoreLocation "Cert:\$store\My"
        $created += $leaf
        $reservation = New-PortListener
        $port = $reservation.LocalEndpoint.Port.ToString()
        $reservation.Stop()
        $serverPeer = Start-Peer @('--tls-server','--dh','none','--proto','tcp-server','--local','127.0.0.1','--port',$port,'--ca','ca.pem','--pkcs12','server.p12','--askpass','pass','--remote-cert-eku','1.3.6.1.5.5.7.3.2') @{}
        Wait-Management $serverPeer 'Listening for incoming TCP connection'
        $scope = if ($store -eq 'CurrentUser') { 'AZVPN-USER' } else { 'AZVPN-MACHINE' }
        $envs = @{AZVPN_CERT_CALLER_SID=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; AZVPN_CERT_CALLER_SESSION=[Diagnostics.Process]::GetCurrentProcess().SessionId.ToString(); AZVPN_CERT_ISSUER=$ca.Subject; AZVPN_CERT_THUMBPRINT=$leaf.Thumbprint}
        $clientOptions = @('--tls-client','--proto','tcp-client','--remote','127.0.0.1',$port,'--nobind','--ca','ca.pem','--cryptoapicert',$scope,'--remote-cert-eku','1.3.6.1.5.5.7.3.1')
        # A matching leaf hash must still satisfy the requested issuer.
        $wrongIssuer = $envs.Clone()
        $wrongIssuer.AZVPN_CERT_ISSUER = "CN=wrong-$runId"
        $rejected = Start-Peer $clientOptions $wrongIssuer
        Wait-Management $rejected '^>FATAL:Cannot load certificate'
        $rejected.socket.Close()
        if ($store -eq 'CurrentUser') { $envs.Remove('AZVPN_CERT_THUMBPRINT') }
        $clientPeer = Start-Peer $clientOptions $envs
        Wait-Management $clientPeer 'Peer Connection Initiated'
        Wait-Management $serverPeer 'Peer Connection Initiated'
        $clientPeer.socket.Close()
        $serverPeer.socket.Close()
        Write-Output "$store Personal store passed mutual TLS with a non-exportable private key"
    }
} catch {
    Get-ChildItem -LiteralPath $dir.FullName -Filter 'peer-*.log' | ForEach-Object { Get-Content $_ -Tail 15 | Write-Host }
    throw
} finally {
    foreach ($proc in $processes) {
        if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
        $proc.Dispose()
    }
    foreach ($cert in $created) { Remove-Item -LiteralPath $cert.PSPath -DeleteKey }
    $dir.Delete($true)
}
