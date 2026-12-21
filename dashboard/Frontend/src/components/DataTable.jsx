// Sortable, paginated table. Columns: { key, header, render?, sortValue?, align?, width? }.
import { useMemo, useState } from "react";
import { EmptyState } from "./States";

export default function DataTable({
  columns,
  rows,
  rowKey,
  onRowClick,
  selectedKey,
  pageSize = 50,
  initialSort,
  rowClassName,
  emptyTitle = "Nothing to show",
  emptyText,
  maxHeight,
}) {
  const [sort, setSort] = useState(initialSort ?? null);
  const [page, setPage] = useState(0);

  const sorted = useMemo(() => {
    if (!sort) return rows;
    const column = columns.find((item) => item.key === sort.key);
    if (!column) return rows;
    const valueOf = column.sortValue ?? ((row) => row[column.key]);
    const direction = sort.dir === "asc" ? 1 : -1;
    return [...rows].sort((a, b) => {
      const x = valueOf(a);
      const y = valueOf(b);
      if (x == null && y == null) return 0;
      if (x == null) return 1;
      if (y == null) return -1;
      return (x > y ? 1 : x < y ? -1 : 0) * direction;
    });
  }, [rows, sort, columns]);

  const pageCount = Math.max(1, Math.ceil(sorted.length / pageSize));
  const current = Math.min(page, pageCount - 1);
  const visible = sorted.slice(
    current * pageSize,
    current * pageSize + pageSize,
  );

  function toggleSort(column) {
    if (column.sortable === false) return;
    setSort((previous) => {
      if (previous?.key !== column.key) return { key: column.key, dir: "desc" };
      return { key: column.key, dir: previous.dir === "desc" ? "asc" : "desc" };
    });
    setPage(0);
  }

  if (!rows.length)
    return <EmptyState title={emptyTitle}>{emptyText}</EmptyState>;

  return (
    <div>
      <div className="table-wrap" style={maxHeight ? { maxHeight } : undefined}>
        <table className="table">
          <thead>
            <tr>
              {columns.map((column) => {
                const active = sort?.key === column.key;
                return (
                  <th
                    key={column.key}
                    className={`${column.sortable === false ? "" : "sortable"} ${column.align === "right" ? "right" : ""}`}
                    style={column.width ? { width: column.width } : undefined}
                    onClick={() => toggleSort(column)}
                    aria-sort={
                      active
                        ? sort.dir === "asc"
                          ? "ascending"
                          : "descending"
                        : undefined
                    }
                  >
                    {column.header}
                    {active && (
                      <span className="sort-arrow">
                        {sort.dir === "asc" ? "▲" : "▼"}
                      </span>
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {visible.map((row) => {
              const key = rowKey(row);
              return (
                <tr
                  key={key}
                  className={`${onRowClick ? "clickable" : ""} ${key === selectedKey ? "selected" : ""} ${rowClassName?.(row) ?? ""}`}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                >
                  {columns.map((column) => (
                    <td
                      key={column.key}
                      className={column.align === "right" ? "right" : ""}
                    >
                      {column.render
                        ? column.render(row)
                        : (row[column.key] ?? "–")}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {pageCount > 1 && (
        <div className="pager">
          <span>
            {(current * pageSize + 1).toLocaleString()}–
            {Math.min(sorted.length, (current + 1) * pageSize).toLocaleString()}{" "}
            of {sorted.length.toLocaleString()}
          </span>
          <div className="pager-buttons">
            <button
              className="btn small"
              disabled={current === 0}
              onClick={() => setPage(0)}
            >
              First
            </button>
            <button
              className="btn small"
              disabled={current === 0}
              onClick={() => setPage(current - 1)}
            >
              Previous
            </button>
            <span>
              Page {current + 1} of {pageCount}
            </span>
            <button
              className="btn small"
              disabled={current >= pageCount - 1}
              onClick={() => setPage(current + 1)}
            >
              Next
            </button>
            <button
              className="btn small"
              disabled={current >= pageCount - 1}
              onClick={() => setPage(pageCount - 1)}
            >
              Last
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
