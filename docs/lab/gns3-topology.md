# Team GNS3 lab topology

The Security subteam's GNS3 lab runs from a Red Hat server VM through routers R1 (Cisco) and IOU2
(Cisco IOU) to a Windows Server VM, with a Cloud1 link to the outside. GNS3 can capture on any of
those links, so attack reruns can save pcaps directly. The Docker lab in
`network-anomaly-detection/lab/` reproduces this layout with FRRouting and Linux containers, and
removes the outside link on purpose.

Diagram contributed on the `Security` branch:

<img width="1269" height="533" alt="image" src="https://github.com/user-attachments/assets/113b196f-468c-4af3-bade-a6653c3ae606" />
