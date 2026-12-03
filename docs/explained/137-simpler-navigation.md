# 137. A simpler left rail

The left rail used to list all fourteen pages in three groups (Investigate, Watch, Act), plus
Settings. Most people use a handful of them every day, and the rest made the everyday ones harder
to find.

From 1.137.0 the rail shows:

* **Overview, Cases, Graph, People, Monitor, Exposure**: the everyday pages;
* **Settings**;
* **More**: every page, in its group, the same sheet phones already used.

Nothing was removed:

* **The page you are on joins the rail** while you are there. Open Ratings from More and it appears in
  the rail, highlighted, until you go somewhere else, so you always see where you are.
* **Counts still show.** If a page behind More has a count (for example urgent attack paths), the count
  shows on More.
* **Keyboard shortcuts work as before**: X Executive, P Paths, H History, A Ransomware, S Suppliers,
  W Fixes, C Compliance, R Ratings. Ctrl K (⌘K on a Mac) finds any page by name.

Phones keep their four tabs and More.

For developers: the rail shows `.nav-item` elements marked `data-core`. The phone tabs (`data-primary`)
must be among them, which `tests/test_web_modules.py` checks. The accessibility audit now also scans
the desktop More sheet.
