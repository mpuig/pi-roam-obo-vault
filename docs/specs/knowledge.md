# Knowledge taint
After a tool with the obo__knowledge__ prefix returns, the existing Vault execution gate refuses irreversible bash calls in that conversation. A fresh conversation retains its own state. Test with synthetic tool output and a recording bash stub. No command is executed.
