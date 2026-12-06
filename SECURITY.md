# Security policy for ultraqa

## Threat model

Page content and spec passages can influence the model. Authorization belongs in the executor. Configure an explicit development host-and-port allowlist, use a disposable low-privilege account and keep write permissions scoped. Step and cost limits bound an episode's resource use.

The spec lookup reads the QA system's own index. Review material before indexing it and treat saved findings as potentially sensitive. The standalone browser connects separately from the guarded HTTP tool. Constrain browser network access at the container boundary and protect the findings API and its bearer tokens.

## Reporting a vulnerability

Email [sh00r3k@gmail.com](mailto:sh00r3k@gmail.com) with the affected revision, the boundary crossed, the observed impact and a minimal example using synthetic data. Keep identifying records and credentials out of the report. Coordinate disclosure privately while the maintainer evaluates a fix.
