# Final-Project-8200-
This project is in partial completion of ITIS8200 (Group 16), focusing on the development of an artifact that protects personal data from AI requesters using ABAC.

**How to run** 
  Open the Codespace in GitHub and in the terminal type this command: “python3 audit_log.py”. This should create three files, audit.key, demo_audit.log, and demo_audit.log.head files on the left hand side. The terminal output demonstrates both the secure system (Attribute-Based Access Control engine) along with the failure case (Role-Based Access Control).


**Explanation**
  The access rules, which are written by the user, are stored in rules.json, and the requests from the "recommender" are stored in requests.json. audit_log.py loads request files that are both valid and outside the permitted time window. For each request, mismatch_reasons() and env_reasons() compare the attributes against each rule to identify if there is not a match. Then, decide() uses the results to return either ALLOW or DENIED, applying deny-overrides or default-deny (note: a missing attribute counts as a non-match). The demo runs the requests through the ABAC or ‘correct’ engine and through a RBAC or ‘flawed’ engine that ignores the situational factors, to show what information can leak when context is not checked.
  Each decision is recorded by log_decision(), which calls append_entry(). That function established the HMAC seal derived from the secret key, the current entry, and the previous entry, therefore forming the chain. The demo then simulates an attacker who edits or deletes a log entry. verify_log() re-checks the whole log and detects two things: 1) the entry points to the previous entry's seal to identify deletion, 2) whether recomputing each entry's seal matches the stored seal to verify  if any entries have been edited. This is how both the ABAC and HMAC audit log mechanisms are implemented, in addition to how the attacks from the requester are implemented.


***Limitations** 
  First, the time collected by the system would come from the server rather than a request, however, any Network implementation would be outside of the scope of this project. Then, the key file should be stored separate from the log for confidentiality. Finally, HMAC is not a preventative measure, rather a detection method to identify log tampering. 

