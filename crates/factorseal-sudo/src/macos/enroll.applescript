on run argv
    set {accountID, processID, fingerprint, previousKey, messageText} to argv
    set helperPath to "/Library/PrivilegedHelperTools/dev.factorseal.sudo/enroll"
    set commandText to helperPath & " " & quoted form of accountID & " " & quoted form of processID & " " & quoted form of fingerprint & " " & quoted form of previousKey
    do shell script commandText with prompt messageText with administrator privileges
end run
