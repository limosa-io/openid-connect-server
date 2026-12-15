## v0.4.4

- Preserve explicit UserInfo claims across refreshes with the OpenID Connect refresh grant. Applications can restrict transfers through a policy. Thanks to @RobertMe for reporting #21.
- Check response compatibility before code exchange and show the required response in the setup example. Thanks to @mricherzhagen for #32.
- Incorporate Paul Mehrer's (@paulmhh) explicit nullable parameter fixes from #34. Test PHP 8.2–8.5 with League OAuth2 Server 8 and 9.
- Correct the license files and README to match Composer's LGPL-3.0-only declaration for this release. Include both LGPLv3 and GPLv3 texts (#33).
