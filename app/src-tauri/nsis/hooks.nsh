!macro NSIS_HOOK_PREUNINSTALL
  ; Restore user Windows System Proxy settings before removing Noctis.
  nsExec::ExecToLog '"$INSTDIR\${MAINBINARYNAME}.exe" --uninstall-cleanup'
!macroend
