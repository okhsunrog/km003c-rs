//! The recording schema: one table of columns, the row type it declares,
//! and the row's fixed-size journal encoding.

// Without a table writer only the row type is used, as by `watch --json`.
#![cfg_attr(not(feature = "tables"), allow(dead_code))]

use crate::measurement::MeasurementSample;
use crate::offline_view::{OfflineRecordingView, OfflineViewSample};

/// Where a recording starts on the accumulator's timeline and totals.
///
/// Rows are relative to it, so a capture started mid-stream begins at zero.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct RecordingOrigin {
    elapsed_us: u64,
    charge_uah: f64,
    energy_uwh: f64,
    charge_throughput_uah: f64,
    energy_throughput_uwh: f64,
    cumulative_missing_samples: u64,
    cumulative_interpolated_duration_us: u64,
    cumulative_discarded_repeats: u64,
}

impl From<Option<MeasurementSample>> for RecordingOrigin {
    fn from(sample: Option<MeasurementSample>) -> Self {
        sample.map_or_else(Self::default, |sample| Self {
            elapsed_us: sample.elapsed_us,
            charge_uah: sample.charge_uah,
            energy_uwh: sample.energy_uwh,
            charge_throughput_uah: sample.charge_throughput_uah,
            energy_throughput_uwh: sample.energy_throughput_uwh,
            cumulative_missing_samples: sample.cumulative_missing_samples,
            cumulative_interpolated_duration_us: sample.cumulative_interpolated_duration_us,
            cumulative_discarded_repeats: sample.cumulative_discarded_repeats,
        })
    }
}

/// Declares the recording schema: each line is a column, in file order, with
/// its Rust type, and `[offline]` for the columns an offline log stores.
///
/// From the one list come [`MeasurementRow`], [`COLUMNS`], the journal record
/// size and encoding, and the cells a row or an offline sample fills in.
macro_rules! recording_schema {
    ($($field:ident: $ty:ty $([$offline:ident])?),* $(,)?) => {
        /// One measurement as a row of the recording schema: the columns of
        /// Parquet and CSV recordings, by the same names, and with `serde`
        /// the `sample` records of `km003c watch --json`. The units are in
        /// the names: µV, µA, µW, µAh and µWh.
        #[derive(Debug, Default, Clone, Copy, PartialEq)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize))]
        #[allow(missing_docs)]
        pub struct MeasurementRow {
            $(pub $field: $ty,)*
        }

        /// The columns of the recording schema, in file order.
        pub(crate) const COLUMNS: [Column; COLUMN_COUNT] = [$(Column {
            name: stringify!($field),
            kind: <$ty as ColumnValue>::KIND,
            offline: recording_schema!(@offline $($offline)?),
        }),*];

        pub(crate) const COLUMN_COUNT: usize = [$(stringify!($field)),*].len();

        /// Journal record size: the columns in order, little-endian, with a
        /// `bool` as one byte.
        #[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
        pub(crate) const ROW_SIZE: usize = 0 $(+ <$ty as ColumnValue>::SIZE)*;

        impl MeasurementRow {
            pub(crate) fn cells(&self) -> Cells {
                [$(Some(self.$field.into_cell())),*]
            }

            #[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
            pub(crate) fn encode(&self, out: &mut Vec<u8>) {
                $(self.$field.write_le(out);)*
            }

            #[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
            // The last field's split leaves an empty rest that is not read.
            #[allow(unused_assignments)]
            pub(crate) fn decode(record: &[u8; ROW_SIZE]) -> Self {
                let mut rest = &record[..];
                Self {
                    $($field: {
                        let (field, tail) = rest.split_at(<$ty as ColumnValue>::SIZE);
                        rest = tail;
                        <$ty as ColumnValue>::read_le(field)
                    },)*
                }
            }
        }

        impl OfflineViewSample {
            /// The sample's cells; the columns an offline log does not
            /// store are empty.
            pub(crate) fn cells(&self) -> Cells {
                [$(recording_schema!(@cell self, $field $(, $offline)?)),*]
            }
        }

        /// Measurements by column, named and typed as the columns of Parquet
        /// and CSV recordings. The columns a recording stored on the meter
        /// lacks (its device time, sample quality, CC and D+/D−) are
        /// `Option`s: whole for measurements from a stream or a capture,
        /// `None` for such a recording.
        ///
        /// Plain vectors, for computing on directly or handing to a data
        /// frame library, as with polars:
        ///
        /// ```ignore
        /// use km003c_lib::recording::{ColumnValues, MeasurementColumns};
        /// use polars::prelude::*;
        ///
        /// fn to_dataframe(columns: MeasurementColumns) -> PolarsResult<DataFrame> {
        ///     let columns: Vec<Column> = columns
        ///         .into_named()
        ///         .map(|(name, values)| match values {
        ///             ColumnValues::U32(v) => Column::new(name.into(), v),
        ///             ColumnValues::U64(v) => Column::new(name.into(), v),
        ///             ColumnValues::I64(v) => Column::new(name.into(), v),
        ///             ColumnValues::F64(v) => Column::new(name.into(), v),
        ///             ColumnValues::Bool(v) => Column::new(name.into(), v),
        ///         })
        ///         .collect();
        ///     DataFrame::new_infer_height(columns)
        /// }
        /// ```
        #[derive(Debug, Clone, PartialEq)]
        #[allow(missing_docs)]
        pub struct MeasurementColumns {
            $(pub $field: recording_schema!(@column $ty $(, $offline)?),)*
        }

        impl Default for MeasurementColumns {
            /// No rows, with every column present.
            fn default() -> Self {
                Self {
                    $($field: recording_schema!(@empty $($offline)?),)*
                }
            }
        }

        impl MeasurementColumns {
            /// Rows as columns.
            pub fn from_rows(rows: impl IntoIterator<Item = MeasurementRow>) -> Self {
                let mut columns = Self::default();
                for row in rows {
                    $(recording_schema!(@push columns.$field, row.$field $(, $offline)?);)*
                }
                columns
            }

            /// A recording stored on the meter, by column; the columns it
            /// does not store are `None`.
            pub fn from_offline(view: &OfflineRecordingView) -> Self {
                Self {
                    $($field: recording_schema!(@offline_column view, $field $(, $offline)?),)*
                }
            }

            /// The columns present, in file order, by their names in the
            /// schema.
            pub fn into_named(self) -> impl Iterator<Item = (&'static str, ColumnValues)> {
                let mut named = Vec::with_capacity(COLUMN_COUNT);
                $(
                    if let Some(values) = recording_schema!(@present self.$field $(, $offline)?) {
                        named.push((stringify!($field), ColumnValue::into_values(values)));
                    }
                )*
                named.into_iter()
            }

            /// Columns by name, as a file reader found them; `None` for a
            /// column the file does not have or leaves empty.
            pub(crate) fn from_named(
                mut take: impl FnMut(&'static str) -> Option<ColumnValues>,
            ) -> Result<Self, String> {
                let columns = Self {
                    $($field: recording_schema!(@take take, $field, $ty $(, $offline)?),)*
                };
                let rows = columns.len();
                let mut lengths = Vec::new();
                $(lengths.push((stringify!($field), recording_schema!(@length columns.$field $(, $offline)?)));)*
                match lengths.into_iter().find(|(_, length)| length.is_some_and(|length| length != rows)) {
                    Some((name, _)) => Err(format!("column {name} is not as long as elapsed_us")),
                    None => Ok(columns),
                }
            }
        }
    };
    (@column $ty:ty, offline) => { Vec<$ty> };
    (@column $ty:ty) => { Option<Vec<$ty>> };
    (@empty offline) => { Vec::new() };
    (@empty) => { Some(Vec::new()) };
    (@push $column:expr, $value:expr, offline) => { $column.push($value) };
    (@push $column:expr, $value:expr) => {
        if let Some(column) = $column.as_mut() {
            column.push($value);
        }
    };
    (@offline_column $view:ident, $field:ident, offline) => {
        $view.samples.iter().map(|sample| sample.$field).collect()
    };
    (@offline_column $view:ident, $field:ident) => { None };
    (@present $column:expr, offline) => { Some($column) };
    (@present $column:expr) => { $column };
    (@length $column:expr, offline) => { Some($column.len()) };
    (@length $column:expr) => { $column.as_ref().map(Vec::len) };
    (@take $take:ident, $field:ident, $ty:ty, offline) => {
        $take(stringify!($field))
            .ok_or(concat!("column ", stringify!($field), " is missing or empty"))?
            .into_vec::<$ty>()
            .ok_or(concat!("column ", stringify!($field), " has the wrong type"))?
    };
    (@take $take:ident, $field:ident, $ty:ty) => {
        match $take(stringify!($field)) {
            Some(values) => Some(
                values
                    .into_vec::<$ty>()
                    .ok_or(concat!("column ", stringify!($field), " has the wrong type"))?,
            ),
            None => None,
        }
    };
    (@offline offline) => { true };
    (@offline) => { false };
    (@cell $sample:ident, $field:ident, offline) => { Some($sample.$field.into_cell()) };
    (@cell $sample:ident, $field:ident) => { None };
}

recording_schema! {
    elapsed_us: u64 [offline],
    sample_index: u64 [offline],
    device_time_ms: u32,
    sample_rate_hz: u32,
    missing_samples: u32,
    gap_duration_us: u64,
    interpolated: bool,
    cumulative_missing_samples: u64,
    cumulative_interpolated_duration_us: u64,
    discarded_repeats: u32,
    cumulative_discarded_repeats: u64,
    vbus_uv: i64 [offline],
    ibus_ua: i64 [offline],
    power_uw: i64 [offline],
    charge_uah: f64 [offline],
    energy_uwh: f64 [offline],
    charge_throughput_uah: f64 [offline],
    energy_throughput_uwh: f64 [offline],
    cc1_uv: i64,
    cc2_uv: i64,
    dp_uv: i64,
    dm_uv: i64,
}

/// One column of the recording schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Column {
    pub(crate) name: &'static str,
    pub(crate) kind: ColumnKind,
    /// Offline logs store this column; their exports leave the others empty.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) offline: bool,
}

/// The type of a column's values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ColumnKind {
    U32,
    U64,
    I64,
    F64,
    Bool,
}

/// One value of a row.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Cell {
    U32(u32),
    U64(u64),
    I64(i64),
    F64(f64),
    Bool(bool),
}

impl std::fmt::Display for Cell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::U32(value) => value.fmt(f),
            Self::U64(value) => value.fmt(f),
            Self::I64(value) => value.fmt(f),
            Self::F64(value) => value.fmt(f),
            Self::Bool(value) => value.fmt(f),
        }
    }
}

/// A row as cells in column order; `None` where a value is unavailable.
pub(crate) type Cells = [Option<Cell>; COLUMN_COUNT];

/// The values of one column, typed as the recording schema types it.
#[derive(Debug, Clone, PartialEq)]
pub enum ColumnValues {
    U32(Vec<u32>),
    U64(Vec<u64>),
    I64(Vec<i64>),
    F64(Vec<f64>),
    Bool(Vec<bool>),
}

impl ColumnValues {
    /// No values yet, of `kind`.
    pub(crate) const fn new(kind: ColumnKind) -> Self {
        match kind {
            ColumnKind::U32 => Self::U32(Vec::new()),
            ColumnKind::U64 => Self::U64(Vec::new()),
            ColumnKind::I64 => Self::I64(Vec::new()),
            ColumnKind::F64 => Self::F64(Vec::new()),
            ColumnKind::Bool => Self::Bool(Vec::new()),
        }
    }

    pub fn len(&self) -> usize {
        match self {
            Self::U32(values) => values.len(),
            Self::U64(values) => values.len(),
            Self::I64(values) => values.len(),
            Self::F64(values) => values.len(),
            Self::Bool(values) => values.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The values as a vector of `T`, if they are of that type.
    #[allow(private_bounds)]
    pub fn into_vec<T: ColumnValue>(self) -> Option<Vec<T>> {
        T::from_values(self)
    }
}

/// A Rust type a column holds.
pub(crate) trait ColumnValue: Copy {
    const KIND: ColumnKind;
    fn into_values(values: Vec<Self>) -> ColumnValues;
    fn from_values(values: ColumnValues) -> Option<Vec<Self>>;
    /// Bytes in a journal record.
    #[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
    const SIZE: usize;
    fn into_cell(self) -> Cell;
    #[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
    fn write_le(self, out: &mut Vec<u8>);
    #[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
    fn read_le(bytes: &[u8]) -> Self;
}

macro_rules! numeric_column {
    ($($ty:ty => $kind:ident),*) => {$(
        impl ColumnValue for $ty {
            const KIND: ColumnKind = ColumnKind::$kind;
            fn into_values(values: Vec<Self>) -> ColumnValues {
                ColumnValues::$kind(values)
            }
            fn from_values(values: ColumnValues) -> Option<Vec<Self>> {
                match values {
                    ColumnValues::$kind(values) => Some(values),
                    _ => None,
                }
            }
            #[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
            const SIZE: usize = size_of::<$ty>();
            fn into_cell(self) -> Cell {
                Cell::$kind(self)
            }
            #[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
            fn write_le(self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_le_bytes());
            }
            #[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
            fn read_le(bytes: &[u8]) -> Self {
                Self::from_le_bytes(bytes.try_into().expect("a field of SIZE bytes"))
            }
        }
    )*};
}

numeric_column!(u32 => U32, u64 => U64, i64 => I64, f64 => F64);

impl ColumnValue for bool {
    const KIND: ColumnKind = ColumnKind::Bool;
    fn into_values(values: Vec<Self>) -> ColumnValues {
        ColumnValues::Bool(values)
    }
    fn from_values(values: ColumnValues) -> Option<Vec<Self>> {
        match values {
            ColumnValues::Bool(values) => Some(values),
            _ => None,
        }
    }
    #[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
    const SIZE: usize = 1;
    fn into_cell(self) -> Cell {
        Cell::Bool(self)
    }
    #[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
    fn write_le(self, out: &mut Vec<u8>) {
        out.push(u8::from(self));
    }
    #[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
    fn read_le(bytes: &[u8]) -> Self {
        bytes[0] != 0
    }
}

impl MeasurementColumns {
    /// Measurements by column, on their own timeline: times and totals are
    /// the accumulator's, not relative to the first sample.
    pub fn from_samples(samples: &[MeasurementSample]) -> Self {
        Self::from_rows(samples.iter().map(|&sample| MeasurementRow::new(sample)))
    }

    /// Rows, the same in every column.
    pub fn len(&self) -> usize {
        self.elapsed_us.len()
    }

    pub fn is_empty(&self) -> bool {
        self.elapsed_us.is_empty()
    }
}

impl MeasurementRow {
    /// The row of a measurement, as a stream from its start has it.
    pub fn new(sample: MeasurementSample) -> Self {
        Self::from_sample(sample, RecordingOrigin::default(), sample.sample_index)
    }

    pub(crate) fn from_sample(sample: MeasurementSample, origin: RecordingOrigin, sample_index: u64) -> Self {
        Self {
            elapsed_us: sample.elapsed_us.saturating_sub(origin.elapsed_us),
            sample_index,
            device_time_ms: sample.timestamp.as_millis(),
            sample_rate_hz: u32::from(sample.sample_rate_hz),
            missing_samples: u32::from(sample.missing_samples),
            gap_duration_us: sample.gap_duration_us,
            interpolated: sample.interpolated,
            cumulative_missing_samples: sample
                .cumulative_missing_samples
                .saturating_sub(origin.cumulative_missing_samples),
            cumulative_interpolated_duration_us: sample
                .cumulative_interpolated_duration_us
                .saturating_sub(origin.cumulative_interpolated_duration_us),
            discarded_repeats: sample.discarded_repeats,
            cumulative_discarded_repeats: sample
                .cumulative_discarded_repeats
                .saturating_sub(origin.cumulative_discarded_repeats),
            vbus_uv: sample.vbus_uv,
            ibus_ua: sample.ibus_ua,
            power_uw: sample.power_uw,
            charge_uah: sample.charge_uah - origin.charge_uah,
            energy_uwh: sample.energy_uwh - origin.energy_uwh,
            charge_throughput_uah: sample.charge_throughput_uah - origin.charge_throughput_uah,
            energy_throughput_uwh: sample.energy_throughput_uwh - origin.energy_throughput_uwh,
            cc1_uv: sample.cc1_uv,
            cc2_uv: sample.cc2_uv,
            dp_uv: sample.dp_uv,
            dm_uv: sample.dm_uv,
        }
    }
}

#[cfg(all(test, feature = "tables", not(target_arch = "wasm32")))]
pub(crate) fn test_sample(elapsed_us: u64, missing: u64, interpolated_us: u64) -> MeasurementSample {
    MeasurementSample {
        elapsed_us,
        sample_index: 100,
        timestamp: crate::DeviceTime::from_millis(0x0007_002a),
        sample_rate_hz: 50,
        missing_samples: missing as u16,
        gap_duration_us: interpolated_us,
        interpolated: missing > 0,
        cumulative_missing_samples: missing,
        cumulative_interpolated_duration_us: interpolated_us,
        discarded_repeats: 0,
        cumulative_discarded_repeats: 0,
        vbus_uv: 5_000_000,
        ibus_ua: -1_000_000,
        power_uw: -5_000_000,
        charge_uah: -100.0,
        energy_uwh: -500.0,
        charge_throughput_uah: 100.0,
        energy_throughput_uwh: 500.0,
        cc1_uv: 1_000_000,
        cc2_uv: 0,
        dp_uv: 600_000,
        dm_uv: 500_000,
    }
}

#[cfg(all(test, feature = "tables", not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn rows_are_relative_to_the_start() {
        let origin = RecordingOrigin::from(Some(test_sample(1_000_000, 2, 40_000)));
        let row = MeasurementRow::from_sample(test_sample(2_000_000, 3, 60_000), origin, 0);

        assert_eq!(row.elapsed_us, 1_000_000);
        assert_eq!(row.sample_index, 0);
        assert_eq!(row.cumulative_missing_samples, 1);
        assert_eq!(row.cumulative_interpolated_duration_us, 20_000);
        assert_eq!(row.charge_uah, 0.0);
    }

    #[test]
    fn the_schema_and_the_journal_record_keep_their_layout() {
        // Journals written before an upgrade must still decode.
        assert_eq!(COLUMN_COUNT, 22);
        assert_eq!(ROW_SIZE, 153);
        assert_eq!(COLUMNS[6].name, "interpolated");
        assert_eq!(COLUMNS[6].kind, ColumnKind::Bool);
        let offline: Vec<_> = COLUMNS
            .iter()
            .filter(|column| column.offline)
            .map(|column| column.name)
            .collect();
        assert_eq!(
            offline,
            [
                "elapsed_us",
                "sample_index",
                "vbus_uv",
                "ibus_ua",
                "power_uw",
                "charge_uah",
                "energy_uwh",
                "charge_throughput_uah",
                "energy_throughput_uwh"
            ]
        );
    }

    #[test]
    fn journal_encoding_round_trips() {
        let row = MeasurementRow::from_sample(test_sample(20_000, 1, 20_000), RecordingOrigin::default(), 7);
        let mut bytes = Vec::new();
        row.encode(&mut bytes);

        assert_eq!(bytes.len(), ROW_SIZE);
        assert_eq!(MeasurementRow::decode(bytes.as_slice().try_into().unwrap()), row);
    }
}
