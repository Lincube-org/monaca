/**
 * The shape a page hands to `DataView`.
 *
 * It lives in a plain module rather than inside the SFC because `<script setup>` cannot export
 * types, and pages need the type to declare their columns.
 */
export interface DataColumn {
  /** Also the slot name (`#cell-<key>`) that renders this column. */
  key: string;
  label: string;
  /** Table-cell classes, e.g. a max width so a long URL truncates instead of widening the table. */
  cellClass?: string;
  /** The column that names the row: it becomes the card's title and the frozen column on a phone. */
  primary?: boolean;
  /** Columns that only make sense side by side (actions, checkboxes) stay out of the card view. */
  cards?: false;
}
