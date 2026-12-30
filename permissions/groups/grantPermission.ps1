################################################################
# HelloID-Conn-Prov-Target-IProtect-GrantPermission-Group
# PowerShell V2
################################################################

# Enable TLS1.2
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12

#region functions
function Resolve-IProtectError {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]
        $ErrorObject
    )
    process {
        $httpErrorObj = [PSCustomObject]@{
            ScriptLineNumber = $ErrorObject.InvocationInfo.ScriptLineNumber
            Line             = $ErrorObject.InvocationInfo.Line
            ErrorDetails     = $ErrorObject.Exception.Message
            FriendlyMessage  = $ErrorObject.Exception.Message
        }
        if (-not [string]::IsNullOrEmpty($ErrorObject.ErrorDetails.Message)) {
            $httpErrorObj.ErrorDetails = $ErrorObject.ErrorDetails.Message
        }
        elseif ($ErrorObject.Exception.GetType().FullName -eq 'System.Net.WebException') {
            if ($null -ne $ErrorObject.Exception.Response) {
                $streamReaderResponse = [System.IO.StreamReader]::new($ErrorObject.Exception.Response.GetResponseStream()).ReadToEnd()
                if (-not [string]::IsNullOrEmpty($streamReaderResponse)) {
                    $httpErrorObj.ErrorDetails = $streamReaderResponse
                }
            }
        }
        try {
            $errorDetailsObject = ($httpErrorObj.ErrorDetails | ConvertFrom-Json)
            # Make sure to inspect the error result object and add only the error message as a FriendlyMessage.
            # $httpErrorObj.FriendlyMessage = $errorDetailsObject.message
            $httpErrorObj.FriendlyMessage = $httpErrorObj.ErrorDetails # Temporarily assignment
        }
        catch {
            $httpErrorObj.FriendlyMessage = $httpErrorObj.ErrorDetails
        }
        Write-Output $httpErrorObj
    }
}

function Get-IProtectAuthenticationContext {
    [CmdletBinding()]
    param ()

    try {
        Write-Information 'Authenticating with IProtect'

        $baseUrl    = "$($actionContext.Configuration.BaseUrl)/Webcontrols"
        $xmlBody    = '<?xml version="1.0" encoding="UTF-8"?><query><sql>select VERSION from IEDATA</sql></query>'
        $webSession = New-Object Microsoft.PowerShell.Commands.WebRequestSession

        # Trigger CSRF challenge
        try {
            $null = Invoke-WebRequest `
                -Uri "$baseUrl/xmlsql" `
                -Method POST `
                -ContentType 'application/xml' `
                -Body $xmlBody `
                -WebSession $webSession `
                -UseBasicParsing `
                -ErrorAction Stop
        }
        catch {
            if ($_.Exception.Response.StatusCode.value__ -ne 403) {
                throw
            }
        }

        $xsrfToken = (
            $webSession.Cookies.GetCookies("$baseUrl/") |
            Where-Object Name -eq 'Host-X-XSRF-TOKEN'
        ).Value

        if (-not $xsrfToken) {
            throw 'No Host-X-XSRF-TOKEN received during initial authentication.'
        }

        # Retry with token
        $null = Invoke-WebRequest `
            -Uri "$baseUrl/xmlsql" `
            -Method POST `
            -ContentType 'application/xml' `
            -Body $xmlBody `
            -Headers @{
                'X-XSRF-TOKEN' = $xsrfToken
            } `
            -WebSession $webSession `
            -UseBasicParsing `
            -ErrorAction Stop

        # Login
        $authenticationResult = Invoke-WebRequest `
            -Uri "$baseUrl/j_security_check" `
            -Method POST `
            -ContentType 'application/x-www-form-urlencoded' `
            -Headers @{
                'X-XSRF-TOKEN' = $xsrfToken
            } `
            -WebSession $webSession `
            -UseBasicParsing `
            -Body ('j_username={0}&j_password={1}&_csrf={2}&_crsf={2}' -f `
                [uri]::EscapeDataString($actionContext.Configuration.UserName),
                [uri]::EscapeDataString($actionContext.Configuration.Password),
                [uri]::EscapeDataString($xsrfToken)) `
            -ErrorAction Stop

        # A failed login is redirected to the login error page, which also returns status 200
        $responseUri = $authenticationResult.BaseResponse.ResponseUri
        if ($null -eq $responseUri) {
            $responseUri = $authenticationResult.BaseResponse.RequestMessage.RequestUri # PowerShell 7
        }
        if ("$responseUri" -like '*login_error.html*') {
            throw 'Authentication failed with error [Invalid username and/or password or not licensed]'
        }

        # Token is renewed after login
        $newXsrfToken = (
            $webSession.Cookies.GetCookies("$baseUrl/") |
            Where-Object Name -eq 'Host-X-XSRF-TOKEN'
        ).Value

        if (
            -not $newXsrfToken -or
            $authenticationResult.StatusCode -ne 200
        ) {
            throw 'Authentication with IProtect failed.'
        }

        Write-Output $webSession, $newXsrfToken
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function Invoke-IProtectQuery {
    [CmdletBinding()]
    param (
        [Parameter()]
        [string]
        $XsrfToken,

        [Parameter()]
        $WebSession,

        [Parameter()]
        [string]
        $Query,

        [Parameter()]
        [string]
        $QueryType
    )

    if ([string]::IsNullOrWhiteSpace($XsrfToken)) {
        throw 'XsrfToken parameter is required to execute the query'
    }
    if ($null -eq $WebSession) {
        throw 'WebSession parameter is required to execute the query'
    }
    if ($null -eq $Query) {
        throw 'Query parameter is required to execute the query'
    }
    if ($null -eq $QueryType) {
        throw 'QueryType is required to execute the query'
    }
    switch ($QueryType) {
        'query' { $queryBody = "<?xml version=`"1.0`" encoding=`"UTF-8`"?><query><sql>$($query)</sql></query>" }
        'update' { $queryBody = "<?xml version=`"1.0`" encoding=`"UTF-8`"?><update><sql>$($query)</sql></update>" }
    }

    $splatParams = @{
        Uri                = "$($actionContext.Configuration.BaseUrl)/Webcontrols/xmlsql"
        Method             = 'POST'
        Headers            = @{
            'Accept'       = 'text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2'
            'X-XSRF-TOKEN' = $XsrfToken
        }
        UseBasicParsing    = $true
        MaximumRedirection = 0
        ContentType        = 'text/xml;charset=UTF-8'
        Body               = $queryBody
        WebSession         = $WebSession
    }

    try {
        $queryResult = Invoke-WebRequest @splatParams -Verbose:$false
        switch ($queryType) {
            'query' {
                if ($queryResult.Content -ne $null) {
                    if ($queryResult.Content -is [byte[]]) {
                        $contentString = [System.Text.Encoding]::UTF8.GetString($queryResult.Content)
                    }
                    else {
                        $contentString = $queryResult.Content
                    }
                    [xml]$xmlResult = $contentString
                    $resultNode = $xmlResult.RESULT
                    $errorNode = $resultNode.SelectSingleNode('ERROR')
                    if ($null -ne $errorNode) {
                        $errorDescription = $errorNode.DESCRIPTION
                        if ($null -ne $errorDescription) {
                            throw $errorDescription
                        }
                        else {
                            throw "An error occurred but no description was found."
                        }
                    }
                    $rowSetNode = $resultNode.SelectSingleNode('ROWSET')
                    if ($null -ne $rowSetNode) {
                        $rowNodes = $rowSetNode.SelectNodes('ROW')
                        if ($rowNodes.Count -gt 0) {
                            foreach ($row in $rowNodes) {
                                $rowData = @{}
                                foreach ($childNode in $row.ChildNodes) {
                                    $rowData[$childNode.Name] = $childNode.InnerText
                                }
                                $rowDataObject = [PSCustomObject]$rowData
                                Write-Output $rowDataObject
                            }
                        }
                        else {
                            Write-Output $null
                        }
                    }
                }
            }
            'update' {
                [xml] $xmlResult = $queryResult
                $resultNode = $xmlResult.item('RESULT')
                $errorNode = $resultNode.SelectSingleNode('ERROR')
                if ($null -ne $errorNode) {
                    throw $errorNode.DESCRIPTION
                }
                Write-Output $resultNode
            }
        }
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function Invoke-Logout {
    [CmdletBinding()]
    param (
        [Parameter()]
        [string]
        $XsrfToken,

        [Parameter()]
        $WebSession
    )

    $headers = @{
        'Accept'       = 'text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2'
        'X-XSRF-TOKEN' = $XsrfToken
    }
    $body = "<?xml version=`"1.0`" encoding=`"UTF-8`"?><LOGOUT></LOGOUT>"
    $splatWebRequestParameters = @{
        Uri             = $actionContext.Configuration.BaseUrl + "/Webcontrols/xmlsql"
        Method          = 'Post'
        Headers         = $headers
        UseBasicParsing = $true
        ContentType     = 'text/xml;charset=ISO-8859-1'
        Body            = $body
        WebSession      = $WebSession
    }
    try {
        $null = Invoke-WebRequest @splatWebRequestParameters -Verbose:$false -ErrorAction SilentlyContinue
    }
    catch {
        # Logout failure is not critical, so only log"
        $outputContext.AuditLogs.Add([PSCustomObject]@{
                Message = "Warning, IProtect logout failed error: $($_)"
                IsError = $false
            })
    }
}
#endregion

# Begin
try {
    # Verify if [aRef] has a value
    if ([string]::IsNullOrEmpty($($actionContext.References.Account))) {
        throw 'The account reference could not be found'
    }

    $webSession, $xsrfToken = Get-IProtectAuthenticationContext

    Write-Information 'Verifying if a IProtect account exists'
    $queryGetPerson = "
    SELECT
        TABLEEMPLOYEE.PERSONID AS person_personId,
        TABLEPERSON.NAME AS person_Name,
        TABLEPERSON.FirstName AS person_FirstName,
        TABLEPERSON.Prefix AS person_Prefix,
        TABLEEMPLOYEE.BirthDate AS employee_BirthDate,
        TABLEEMPLOYEE.Language AS employee_Language,
        TABLEEMPLOYEE.EMPLOYEEID AS employee_employeeId,
        TABLEEMPLOYEE.SALARYNR AS employee_salaryNr,
        TABLEEMPLOYEE.HireDate AS employee_HireDate,
        TABLEEMPLOYEE.TerminationDate AS employee_TerminationDate
    FROM Person AS TABLEPERSON
    LEFT OUTER JOIN employee AS TABLEEMPLOYEE
        ON TABLEEMPLOYEE.personID = TABLEPERSON.personID
    WHERE
        TABLEPERSON.personID = $($actionContext.References.Account)"
        
    $splatGetUser = @{
        XsrfToken  = $xsrfToken
        WebSession = $webSession
        Query      = $queryGetPerson
        QueryType  = 'query'
    }

    $correlatedAccount = Invoke-IProtectQuery @splatGetUser

    if ($null -ne $correlatedAccount) {
        Write-Information "Getting linked  accessKey Cards of employee [$($actionContext.References.Account)]"
        $queryGetAccessKeys = "SELECT
            accesskeyid,
            rcn,
            personid,
            valid,
            startdate,
            enddate,
            unlimited
        FROM
            accesskey
        WHERE
            personid = $($actionContext.References.Account)"

        $splatGetAccessKeys = @{
            XsrfToken  = $xsrfToken
            WebSession = $webSession
            Query      = $queryGetAccessKeys
            QueryType  = 'query'
        }

        $accessKeyList = Invoke-IProtectQuery @splatGetAccessKeys
    }

    $accessKeyCount = ($accessKeyList | Measure-Object).Count
    if ($null -ne $correlatedAccount -and $accessKeyCount -gt 0) {
        $action = 'GrantPermission'
    }
    elseif ($null -ne $correlatedAccount) {
        $action = 'NoAccessKeysFound'
    }
    else {
        $action = 'NotFound'
    }

    # Process
    switch ($action) {
        'GrantPermission' {
            foreach ($accessKey in $accessKeyList) {
                $insertQuery = "
                INSERT INTO keykeygroup
                    (accesskeyid, keygroupid)
                VALUES
                    ($($accessKey.AccessKeyId), $($actionContext.References.Permission.Reference))
                "

                if (-not($actionContext.DryRun -eq $true)) {
                    Write-Information "Granting IProtect permission: [$($actionContext.PermissionDisplayName)] [$($actionContext.References.Permission.Reference)] to AccessKey [$($accessKey.AccessKeyId)] RCN: [$($accessKey.RCN)]"
                    try {
                        $splatInsertAccessKeys = @{
                            XsrfToken  = $xsrfToken
                            WebSession = $webSession
                            Query      = $insertQuery
                            QueryType  = 'update'
                        }
                        $null = Invoke-IProtectQuery @splatInsertAccessKeys
                    }
                    catch {
                        if ((-not $_.Exception.Message.contains('already exists')) -and (-not $_.Exception.Message.contains('Kolom waarde is niet uniek'))) {
                            # [error="-402"] or [PACS = #error -600#] could also be a solution
                            throw $_
                        }
                    }
                }
                else {
                    Write-Information "[DryRun] Grant IProtect permission: [$($actionContext.References.Permission.Reference)] to AccessKey [$($accessKey.AccessKeyId)] RCN: [$($accessKey.RCN)], will be executed during enforcement"
                }
                $outputContext.AuditLogs.Add([PSCustomObject]@{
                        Message = "Grant permission [$($actionContext.PermissionDisplayName)] [$($actionContext.References.Permission.Reference)] to AccessKey [$($accessKey.AccessKeyId)] RCN: [$($accessKey.RCN)] was successful"
                        IsError = $false
                    })

                if ($null -eq $outputContext.SubPermissions) {
                    throw 'SubPermissions are not enabled'
                }
                $outputContext.SubPermissions.Add(
                    [PSCustomObject]@{
                        DisplayName = "AccessKey RCN: $($accessKey.RCN)"
                        Reference   = [PSCustomObject]@{
                            PermissionId = $($actionContext.References.Permission.reference)
                            AccessKeyID  = $accessKey.AccessKeyId
                        }
                    }
                )

            }

            if ( -not ($outputContext.AuditLogs.IsError -contains $true)) {
                $outputContext.Success = $true
            }
            break
        }

        'NoAccessKeysFound' {
            Write-Information "IProtect account: [$($actionContext.References.Account)] has no linked AccessKeys. Cannot grant permission [$($actionContext.PermissionDisplayName)] [$($actionContext.References.Permission.Reference)]"
            $outputContext.Success = $false
            $outputContext.AuditLogs.Add([PSCustomObject]@{
                    Message = "IProtect account: [$($actionContext.References.Account)] has no linked AccessKeys. Cannot grant permission [$($actionContext.PermissionDisplayName)] [$($actionContext.References.Permission.Reference)]"
                    IsError = $true
                })
            break
        }


        'NotFound' {
            Write-Information "IProtect account: [$($actionContext.References.Account)] could not be found, possibly indicating that it could be deleted"
            $outputContext.Success = $false
            $outputContext.AuditLogs.Add([PSCustomObject]@{
                    Message = "IProtect account: [$($actionContext.References.Account)] could not be found, possibly indicating that it could be deleted"
                    IsError = $true
                })
            break
        }
    }
}
catch {
    $outputContext.success = $false
    $ex = $PSItem
    if ($($ex.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') -or
        $($ex.Exception.GetType().FullName -eq 'System.Net.WebException')) {
        $errorObj = Resolve-IProtectError -ErrorObject $ex
        $auditMessage = "Could not grant IProtect permission. Error: $($errorObj.FriendlyMessage)"
        Write-Warning "Error at Line '$($errorObj.ScriptLineNumber)': $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
    }
    else {
        $auditMessage = "Could not grant IProtect permission. Error: $($_.Exception.Message)"
        Write-Warning "Error at Line '$($ex.InvocationInfo.ScriptLineNumber)': $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"
    }
    $outputContext.AuditLogs.Add([PSCustomObject]@{
            Message = $auditMessage
            IsError = $true
        })
}
finally {
    if ($null -ne $WebSession) {
        $splatLogout = @{
            XsrfToken  = $xsrfToken
            WebSession = $webSession
        }
        $null = Invoke-logout @splatLogout
    }
}