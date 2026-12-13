!macro NSIS_HOOK_PREUNINSTALL
  ; Restore user Windows System Proxy settings and remove autostart entries before uninstalling.
  nsExec::ExecToLog '"$INSTDIR\${MAINBINARYNAME}.exe" --uninstall-cleanup'
  ; Remove any leftover temporary Scheduled Task XML left by a crash so $INSTDIR removes cleanly.
  Delete "$INSTDIR\noctis-task-*.xml"
!macroend
