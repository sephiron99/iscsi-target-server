//! VHD 가상 disk 파일 backend (fixed, dynamic).
//!
//! Microsoft "Virtual Hard Disk Image Format Specification" 1.0의 구조를 따른다. 모든
//! 정수는 big-endian이다.
//!
//! ```text
//! fixed    data | footer
//! dynamic  footer 사본 | dynamic header | BAT | (sector bitmap | data block)... | footer
//! ```
//!
//! dynamic disk는 처음 쓰는 data block을 파일 끝에 덧붙인다. 덧붙이는 순서는 새 footer,
//! block 내용, BAT 항목이다. BAT에 적히기 전에는 아무도 그 block을 읽지 않으므로 어느
//! 단계에서 멈춰도 이미 기록된 data는 그대로이고, 잃는 것은 쓰이지 않는 파일 공간뿐이다.
//!
//! differencing disk와 VHDX는 지원하지 않는다.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::scsi_target::{
    StorageBackend, StorageError, StorageIoOperation, block_io_offset, storage_io_error,
};

/// VHD의 logical sector 크기. 형식에 고정되어 있다.
pub const VHD_SECTOR_SIZE: u32 = 512;

const SECTOR: u64 = VHD_SECTOR_SIZE as u64;
const FOOTER_LENGTH: usize = 512;
const FOOTER_COOKIE: &[u8; 8] = b"conectix";
const FOOTER_CHECKSUM_OFFSET: usize = 64;
const DISK_TYPE_FIXED: u32 = 2;
const DISK_TYPE_DYNAMIC: u32 = 3;
const DISK_TYPE_DIFFERENCING: u32 = 4;

const HEADER_LENGTH: usize = 1024;
const HEADER_COOKIE: &[u8; 8] = b"cxsparse";
const HEADER_CHECKSUM_OFFSET: usize = 36;

const FORMAT_MAJOR_VERSION: u32 = 1;
const VHDX_SIGNATURE: &[u8; 8] = b"vhdxfile";

const BAT_ENTRY_LENGTH: u64 = 4;
const BAT_UNUSED: u32 = u32::MAX;
/// 메모리에 올릴 BAT 항목 수의 상한(64 MiB). 형식의 최대 크기인 2040 GiB를 128 KiB
/// block으로 나눈 것보다 많다. 보통은 2 MiB block이라 100만 개를 넘지 않는다.
const MAX_BAT_ENTRIES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VhdError {
    #[error("the file is not a VHD, or its footer is damaged")]
    InvalidFooter,
    #[error("the file is a VHDX, which is not supported; convert it to VHD")]
    Vhdx,
    #[error("differencing VHDs are not supported")]
    Differencing,
    #[error("unsupported VHD disk type {0}")]
    UnsupportedDiskType(u32),
    #[error("unsupported VHD format version {0:#010x}")]
    UnsupportedVersion(u32),
    #[error("the disk size recorded in the VHD is invalid")]
    InvalidSize,
    #[error("the dynamic VHD header is damaged")]
    InvalidHeader,
    #[error("the VHD block allocation table is damaged")]
    InvalidBlockAllocationTable,
    #[error("the VHD block allocation table is too large")]
    BlockAllocationTableTooLarge,
    #[error("the VHD is in use by another program or LUN")]
    InUse,
    #[error("the VHD cannot grow any further")]
    CannotGrow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VhdFormat {
    #[error("fixed")]
    Fixed,
    #[error("dynamic")]
    Dynamic,
}

/// VHD 파일 하나를 512-byte block 장치로 보여 준다.
///
/// 열려 있는 동안 다른 handle이 파일에 쓰지 못하게 한다([`restrict_sharing`]). dynamic
/// disk는 BAT를 메모리에 두고 쓰므로 다른 writer가 끼어들면 파일 구조가 깨진다.
#[derive(Debug)]
pub struct VhdBackend {
    file: File,
    block_count: u64,
    read_only: bool,
    durable_flush: bool,
    /// fixed disk이면 `None`이다.
    dynamic: Option<DynamicDisk>,
}

impl VhdBackend {
    pub fn open_read_write(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open(path.as_ref(), false)
    }

    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open(path.as_ref(), true)
    }

    fn open(path: &Path, read_only: bool) -> Result<Self, StorageError> {
        let mut options = OpenOptions::new();
        options.read(true).write(!read_only);
        restrict_sharing(&mut options, read_only);
        let mut file = options.open(path).map_err(|error| {
            if is_sharing_violation(&error) {
                VhdError::InUse.into()
            } else {
                storage_io_error(StorageIoOperation::Open, error)
            }
        })?;

        let length = file
            .metadata()
            .map_err(|error| storage_io_error(StorageIoOperation::Metadata, error))?
            .len();
        let located = locate_footer(&mut file, length)?;
        let size = located.footer.current_size;
        if size == 0 || !size.is_multiple_of(SECTOR) {
            return Err(VhdError::InvalidSize.into());
        }
        let dynamic = match located.footer.format {
            VhdFormat::Fixed => {
                if size > located.data_end {
                    return Err(VhdError::InvalidSize.into());
                }
                None
            }
            VhdFormat::Dynamic => {
                let disk = DynamicDisk::load(&mut file, &located)?;
                if !located.at_end && !read_only {
                    // 파일 끝의 footer가 없으면 다른 프로그램이 이 파일을 열지 못한다.
                    tracing::warn!(
                        path = %path.display(),
                        "the VHD footer is damaged; restoring it from the copy in the file header"
                    );
                    write_at(&mut file, disk.footer_offset, &disk.footer)?;
                }
                Some(disk)
            }
        };
        Ok(Self {
            file,
            block_count: size / SECTOR,
            read_only,
            durable_flush: true,
            dynamic,
        })
    }

    pub fn format(&self) -> VhdFormat {
        match self.dynamic {
            None => VhdFormat::Fixed,
            Some(_) => VhdFormat::Dynamic,
        }
    }

    pub fn set_durable_flush(&mut self, value: bool) {
        self.durable_flush = value;
    }

    pub fn durable_flush(&self) -> bool {
        self.durable_flush
    }
}

impl StorageBackend for VhdBackend {
    fn block_size(&self) -> u32 {
        VHD_SECTOR_SIZE
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_blocks(&mut self, lba: u64, output: &mut [u8]) -> Result<(), StorageError> {
        let offset = block_io_offset(lba, output.len(), VHD_SECTOR_SIZE, self.block_count)?;
        match &mut self.dynamic {
            None => read_at(&mut self.file, offset, output),
            Some(disk) => disk.read(&mut self.file, offset, output),
        }
    }

    fn write_blocks(&mut self, lba: u64, input: &[u8]) -> Result<(), StorageError> {
        if self.read_only {
            return Err(StorageError::ReadOnly);
        }
        let offset = block_io_offset(lba, input.len(), VHD_SECTOR_SIZE, self.block_count)?;
        match &mut self.dynamic {
            None => write_at(&mut self.file, offset, input),
            Some(disk) => disk.write(&mut self.file, offset, input, self.durable_flush),
        }
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        // Windows의 FlushFileBuffers는 write 접근이 없는 handle에서 실패한다.
        if self.read_only {
            return Ok(());
        }
        self.file
            .flush()
            .map_err(|error| storage_io_error(StorageIoOperation::Flush, error))?;
        if self.durable_flush {
            self.file
                .sync_all()
                .map_err(|error| storage_io_error(StorageIoOperation::Sync, error))?;
        }
        Ok(())
    }
}

/// 쓰기로 열면 다른 handle을 모두 막고, 읽기로 열면 다른 reader만 허용한다.
///
/// byte range lock(`File::try_lock`)은 쓰지 않는다. 열기 자체는 막지 못해서, 다른
/// 프로그램이 `OpenVirtualDisk`로 이 파일을 열면 오류 없이 server가 끝날 때까지 멈춘다.
#[cfg(windows)]
fn restrict_sharing(options: &mut OpenOptions, read_only: bool) {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_NONE, FILE_SHARE_READ};

    options.share_mode(if read_only {
        FILE_SHARE_READ
    } else {
        FILE_SHARE_NONE
    });
}

#[cfg(not(windows))]
fn restrict_sharing(_options: &mut OpenOptions, _read_only: bool) {}

#[cfg(windows)]
fn is_sharing_violation(error: &std::io::Error) -> bool {
    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

    error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
}

#[cfg(not(windows))]
fn is_sharing_violation(_error: &std::io::Error) -> bool {
    false
}

#[derive(Debug, Clone, Copy)]
struct Footer {
    /// 읽은 그대로의 내용. 파일이 자라면 이대로 새 위치에 다시 쓴다.
    raw: [u8; FOOTER_LENGTH],
    format: VhdFormat,
    current_size: u64,
    /// dynamic header의 위치. fixed disk에서는 의미가 없다.
    header_offset: u64,
}

impl Footer {
    fn parse(raw: [u8; FOOTER_LENGTH]) -> Result<Self, VhdError> {
        if &raw[..8] != FOOTER_COOKIE
            || be_u32(&raw, FOOTER_CHECKSUM_OFFSET) != checksum(&raw, FOOTER_CHECKSUM_OFFSET)
        {
            return Err(VhdError::InvalidFooter);
        }
        let version = be_u32(&raw, 12);
        if version >> 16 != FORMAT_MAJOR_VERSION {
            return Err(VhdError::UnsupportedVersion(version));
        }
        let format = match be_u32(&raw, 60) {
            DISK_TYPE_FIXED => VhdFormat::Fixed,
            DISK_TYPE_DYNAMIC => VhdFormat::Dynamic,
            DISK_TYPE_DIFFERENCING => return Err(VhdError::Differencing),
            other => return Err(VhdError::UnsupportedDiskType(other)),
        };
        Ok(Self {
            raw,
            format,
            // 크기는 CHS geometry가 아니라 Current Size를 쓴다. CHS로는 약 127 GiB까지만
            // 나타낼 수 있고 Windows도 이 값을 쓴다.
            current_size: be_u64(&raw, 48),
            header_offset: be_u64(&raw, 16),
        })
    }
}

struct LocatedFooter {
    footer: Footer,
    /// 파일 끝에서 찾았는지. 아니면 dynamic disk의 첫 sector에 있는 사본이다.
    at_end: bool,
    /// disk 내용과 metadata가 있을 수 있는 범위의 끝.
    data_end: u64,
}

fn locate_footer(file: &mut File, length: u64) -> Result<LocatedFooter, StorageError> {
    let data_end = length
        .checked_sub(FOOTER_LENGTH as u64)
        .ok_or(VhdError::InvalidFooter)?;
    let mut raw = [0; FOOTER_LENGTH];
    read_at(file, data_end, &mut raw)?;
    match Footer::parse(raw) {
        Err(VhdError::InvalidFooter) => {}
        parsed => {
            return Ok(LocatedFooter {
                footer: parsed?,
                at_end: true,
                data_end,
            });
        }
    }

    read_at(file, 0, &mut raw)?;
    if raw.starts_with(VHDX_SIGNATURE) {
        return Err(VhdError::Vhdx.into());
    }
    let footer = Footer::parse(raw)?;
    // fixed disk의 첫 sector는 사본이 아니라 disk 내용이다.
    if footer.format != VhdFormat::Dynamic {
        return Err(VhdError::InvalidFooter.into());
    }
    Ok(LocatedFooter {
        footer,
        at_end: false,
        data_end: length,
    })
}

#[derive(Debug)]
struct DynamicDisk {
    footer: [u8; FOOTER_LENGTH],
    /// footer의 위치이자 다음 data block을 덧붙일 자리.
    footer_offset: u64,
    table_offset: u64,
    /// data block마다 그 sector bitmap이 시작하는 sector 번호. 없으면 [`BAT_UNUSED`]이다.
    table: Vec<u32>,
    block_size: u32,
    bitmap_length: u32,
    /// 마지막으로 쓴 block의 sector bitmap.
    bitmap: Option<(usize, Vec<u8>)>,
}

/// 한 data block 안에 들어가는 I/O 구간.
struct Span {
    index: usize,
    /// data block 안의 byte offset.
    offset: u32,
    length: usize,
}

impl DynamicDisk {
    fn load(file: &mut File, located: &LocatedFooter) -> Result<Self, StorageError> {
        let data_end = located.data_end;
        let header_offset = located.footer.header_offset;
        let header_end = header_offset
            .checked_add(HEADER_LENGTH as u64)
            .filter(|end| header_offset >= SECTOR && *end <= data_end)
            .ok_or(VhdError::InvalidHeader)?;
        let mut header = [0; HEADER_LENGTH];
        read_at(file, header_offset, &mut header)?;
        if &header[..8] != HEADER_COOKIE
            || be_u32(&header, HEADER_CHECKSUM_OFFSET) != checksum(&header, HEADER_CHECKSUM_OFFSET)
        {
            return Err(VhdError::InvalidHeader.into());
        }
        let version = be_u32(&header, 24);
        if version >> 16 != FORMAT_MAJOR_VERSION {
            return Err(VhdError::UnsupportedVersion(version).into());
        }
        let table_offset = be_u64(&header, 16);
        let table_capacity = u64::from(be_u32(&header, 28));
        let block_size = be_u32(&header, 32);
        if !block_size.is_power_of_two() || block_size < VHD_SECTOR_SIZE {
            return Err(VhdError::InvalidHeader.into());
        }

        let entries = located.footer.current_size.div_ceil(u64::from(block_size));
        // 할당하기 전에 상한과 파일 크기로 항목 수를 검사한다.
        if entries > MAX_BAT_ENTRIES {
            return Err(VhdError::BlockAllocationTableTooLarge.into());
        }
        let table_end = table_offset
            .checked_add(table_capacity * BAT_ENTRY_LENGTH)
            .filter(|end| {
                entries <= table_capacity
                    && table_offset >= SECTOR
                    && *end <= data_end
                    && (*end <= header_offset || table_offset >= header_end)
            })
            .ok_or(VhdError::InvalidHeader)?;
        let table_length = usize::try_from(entries * BAT_ENTRY_LENGTH)
            .map_err(|_| VhdError::BlockAllocationTableTooLarge)?;
        let mut raw = vec![0; table_length];
        read_at(file, table_offset, &mut raw)?;
        let table: Vec<u32> = raw
            .as_chunks::<{ BAT_ENTRY_LENGTH as usize }>()
            .0
            .iter()
            .map(|entry| u32::from_be_bytes(*entry))
            .collect();

        // sector마다 1 bit이고 sector 단위로 채운다.
        let bitmap_length = (block_size / VHD_SECTOR_SIZE)
            .div_ceil(8)
            .next_multiple_of(VHD_SECTOR_SIZE);
        let disk = Self {
            footer: located.footer.raw,
            footer_offset: if located.at_end {
                data_end
            } else {
                align_to_sector(data_end)?
            },
            table_offset,
            table,
            block_size,
            bitmap_length,
            bitmap: None,
        };
        disk.validate_table(
            data_end,
            [
                (0, SECTOR),
                (header_offset, header_end),
                (table_offset, table_end),
            ],
        )?;
        Ok(disk)
    }

    /// 모든 data block이 파일 안에 있고 metadata나 다른 block과 겹치지 않는지 확인한다.
    /// 겹친 채로 쓰면 다른 LBA의 내용이나 파일 구조를 덮어쓴다.
    fn validate_table(&self, data_end: u64, metadata: [(u64, u64); 3]) -> Result<(), VhdError> {
        let mut starts: Vec<u32> = self
            .table
            .iter()
            .copied()
            .filter(|entry| *entry != BAT_UNUSED)
            .collect();
        starts.sort_unstable();
        let mut previous_end = 0;
        for sector in starts {
            let start = u64::from(sector) * SECTOR;
            let end = start + self.allocation_length();
            if start < previous_end
                || end > data_end
                || metadata.iter().any(|(from, to)| start < *to && *from < end)
            {
                return Err(VhdError::InvalidBlockAllocationTable);
            }
            previous_end = end;
        }
        Ok(())
    }

    /// data block 하나가 파일에서 차지하는 길이.
    fn allocation_length(&self) -> u64 {
        u64::from(self.bitmap_length) + u64::from(self.block_size)
    }

    /// `offset`부터 `remaining` byte 가운데 첫 data block에 들어가는 구간.
    fn span(&self, offset: u64, remaining: usize) -> Result<Span, StorageError> {
        let block_size = u64::from(self.block_size);
        let index = usize::try_from(offset / block_size).map_err(|_| StorageError::OutOfRange)?;
        // 나머지는 u32인 block_size보다 작다.
        let within = (offset % block_size) as u32;
        let available = usize::try_from(self.block_size - within).unwrap_or(usize::MAX);
        Ok(Span {
            index,
            offset: within,
            length: remaining.min(available),
        })
    }

    /// data block이 할당되어 있으면 그 sector bitmap의 파일 위치를 돌려준다.
    fn allocation(&self, index: usize) -> Result<Option<u64>, StorageError> {
        let entry = *self.table.get(index).ok_or(StorageError::OutOfRange)?;
        Ok((entry != BAT_UNUSED).then(|| u64::from(entry) * SECTOR))
    }

    fn read(
        &mut self,
        file: &mut File,
        mut offset: u64,
        mut output: &mut [u8],
    ) -> Result<(), StorageError> {
        while !output.is_empty() {
            let span = self.span(offset, output.len())?;
            let (current, rest) = output.split_at_mut(span.length);
            match self.allocation(span.index)? {
                None => current.fill(0),
                Some(start) => self.read_block(file, start, &span, current)?,
            }
            offset += span.length as u64;
            output = rest;
        }
        Ok(())
    }

    /// bitmap이 0인 sector는 쓴 적이 없는 것이므로 파일 내용과 관계없이 0으로 읽는다.
    fn read_block(
        &mut self,
        file: &mut File,
        start: u64,
        span: &Span,
        output: &mut [u8],
    ) -> Result<(), StorageError> {
        let data = start + u64::from(self.bitmap_length) + u64::from(span.offset);
        let first = (span.offset / VHD_SECTOR_SIZE) as usize;
        let count = output.len() / VHD_SECTOR_SIZE as usize;
        let bitmap = self.take_bitmap(file, span.index, start)?;
        let mut run = 0;
        while run < count {
            let written = bit(&bitmap, first + run);
            let end = (run + 1..count)
                .find(|sector| bit(&bitmap, first + sector) != written)
                .unwrap_or(count);
            let from = run * VHD_SECTOR_SIZE as usize;
            let part = &mut output[from..end * VHD_SECTOR_SIZE as usize];
            if written {
                read_at(file, data + from as u64, part)?;
            } else {
                part.fill(0);
            }
            run = end;
        }
        self.bitmap = Some((span.index, bitmap));
        Ok(())
    }

    fn write(
        &mut self,
        file: &mut File,
        mut offset: u64,
        mut input: &[u8],
        durable: bool,
    ) -> Result<(), StorageError> {
        while !input.is_empty() {
            let span = self.span(offset, input.len())?;
            let (current, rest) = input.split_at(span.length);
            match self.allocation(span.index)? {
                None => self.append_block(file, &span, current, durable)?,
                Some(start) => self.write_block(file, start, &span, current)?,
            }
            offset += span.length as u64;
            input = rest;
        }
        Ok(())
    }

    fn write_block(
        &mut self,
        file: &mut File,
        start: u64,
        span: &Span,
        input: &[u8],
    ) -> Result<(), StorageError> {
        let data = start + u64::from(self.bitmap_length) + u64::from(span.offset);
        write_at(file, data, input)?;

        let first = (span.offset / VHD_SECTOR_SIZE) as usize;
        let last = first + input.len() / VHD_SECTOR_SIZE as usize;
        // 도중에 실패하면 cache가 비어 있어 다음에 파일에서 다시 읽는다.
        let mut bitmap = self.take_bitmap(file, span.index, start)?;
        if (first..last).any(|sector| !bit(&bitmap, sector)) {
            for sector in first..last {
                bitmap[sector / 8] |= 0x80 >> (sector % 8);
            }
            let from = first / 8;
            write_at(file, start + from as u64, &bitmap[from..last.div_ceil(8)])?;
        }
        self.bitmap = Some((span.index, bitmap));
        Ok(())
    }

    /// 새 data block을 파일 끝에 덧붙이고 `input`을 쓴다. 나머지 sector는 0이다.
    fn append_block(
        &mut self,
        file: &mut File,
        span: &Span,
        input: &[u8],
        durable: bool,
    ) -> Result<(), StorageError> {
        let start = align_to_sector(self.footer_offset)?;
        let sector = u32::try_from(start / SECTOR)
            .ok()
            .filter(|sector| *sector != BAT_UNUSED)
            .ok_or(VhdError::CannotGrow)?;
        let end = start
            .checked_add(self.allocation_length())
            .ok_or(VhdError::CannotGrow)?;

        // 새 footer를 먼저 써서 파일을 늘린다. 공간이 모자라면 여기서 실패하고, 지금의
        // footer는 아직 그대로이므로 길이만 되돌리면 된다. 늘어난 자리는 0으로 읽힌다.
        if let Err(error) = write_at(file, end, &self.footer) {
            let _ = file.set_len(self.footer_offset + FOOTER_LENGTH as u64);
            return Err(error);
        }
        self.footer_offset = end;

        // 이전 footer가 있던 자리는 bitmap이 덮는다. 처음부터 모든 sector를 쓴 것으로
        // 표시해 두면 이 block에 다시 쓸 때 bitmap을 고치지 않아도 된다.
        let bitmap = vec![0xff; self.bitmap_length as usize];
        write_at(file, start, &bitmap)?;
        let data = start + u64::from(self.bitmap_length) + u64::from(span.offset);
        write_at(file, data, input)?;
        // 전원이 끊겨도 BAT가 아직 기록되지 않은 block을 가리키지 않게 한다.
        if durable {
            file.sync_data()
                .map_err(|error| storage_io_error(StorageIoOperation::Sync, error))?;
        }
        write_at(
            file,
            self.table_offset + span.index as u64 * BAT_ENTRY_LENGTH,
            &sector.to_be_bytes(),
        )?;
        *self
            .table
            .get_mut(span.index)
            .ok_or(StorageError::OutOfRange)? = sector;
        self.bitmap = Some((span.index, bitmap));
        Ok(())
    }

    /// block의 sector bitmap을 cache에서 꺼내거나 파일에서 읽는다.
    fn take_bitmap(
        &mut self,
        file: &mut File,
        index: usize,
        start: u64,
    ) -> Result<Vec<u8>, StorageError> {
        match self.bitmap.take() {
            Some((cached, bitmap)) if cached == index => Ok(bitmap),
            _ => {
                let mut bitmap = vec![0; self.bitmap_length as usize];
                read_at(file, start, &mut bitmap)?;
                Ok(bitmap)
            }
        }
    }
}

/// sector bitmap은 byte의 최상위 bit가 앞 sector이다.
fn bit(bitmap: &[u8], sector: usize) -> bool {
    bitmap
        .get(sector / 8)
        .is_some_and(|byte| byte & (0x80 >> (sector % 8)) != 0)
}

fn align_to_sector(offset: u64) -> Result<u64, VhdError> {
    offset
        .checked_next_multiple_of(SECTOR)
        .ok_or(VhdError::CannotGrow)
}

/// checksum 필드를 뺀 모든 byte의 합의 1의 보수.
fn checksum(structure: &[u8], field_offset: usize) -> u32 {
    let sum = structure
        .iter()
        .enumerate()
        .filter(|(index, _)| !(field_offset..field_offset + 4).contains(index))
        .fold(0u32, |sum, (_, byte)| sum.wrapping_add(u32::from(*byte)));
    !sum
}

fn be_u32(value: &[u8], offset: usize) -> u32 {
    let mut bytes = [0; 4];
    bytes.copy_from_slice(&value[offset..offset + 4]);
    u32::from_be_bytes(bytes)
}

fn be_u64(value: &[u8], offset: usize) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&value[offset..offset + 8]);
    u64::from_be_bytes(bytes)
}

fn read_at(file: &mut File, offset: u64, output: &mut [u8]) -> Result<(), StorageError> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| storage_io_error(StorageIoOperation::Seek, error))?;
    file.read_exact(output)
        .map_err(|error| storage_io_error(StorageIoOperation::Read, error))
}

fn write_at(file: &mut File, offset: u64, input: &[u8]) -> Result<(), StorageError> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| storage_io_error(StorageIoOperation::Seek, error))?;
    file.write_all(input)
        .map_err(|error| storage_io_error(StorageIoOperation::Write, error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// `qemu-img create -f vpc -o subformat=dynamic,force_size=on disk.vhd 8M`이 만든
    /// footer와 dynamic header의 앞부분. 나머지 byte는 모두 0이다.
    const QEMU_FOOTER: [u8; 84] = [
        0x63, 0x6f, 0x6e, 0x65, 0x63, 0x74, 0x69, 0x78, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x32, 0xbd, 0xd0, 0x06, 0x71, 0x65,
        0x6d, 0x32, 0x00, 0x05, 0x00, 0x03, 0x57, 0x69, 0x32, 0x6b, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0xff, 0xff, 0x10, 0xff,
        0x00, 0x00, 0x00, 0x03, 0xff, 0xff, 0xeb, 0x22, 0x6a, 0x47, 0xf9, 0x12, 0xfb, 0xa3, 0x40,
        0x72, 0xb0, 0xe6, 0x3f, 0xe9, 0xa3, 0x82, 0xc3, 0x1a,
    ];
    const QEMU_HEADER: [u8; 40] = [
        0x63, 0x78, 0x73, 0x70, 0x61, 0x72, 0x73, 0x65, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x04, 0x00, 0x20, 0x00, 0x00, 0xff, 0xff, 0xf4, 0x73,
    ];
    const HEADER: usize = 512;
    const BAT: usize = 1536;
    const EMPTY_LENGTH: usize = 2560;
    const DATA_BLOCK: usize = 2 * 1024 * 1024;
    const DISK_SECTORS: u64 = 8 * 1024 * 1024 / SECTOR;

    struct TestFile(PathBuf);

    impl TestFile {
        fn new(contents: &[u8]) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "iscsi-target-vhd-{}-{}.vhd",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, contents).unwrap();
            Self(path)
        }

        fn bytes(&self) -> Vec<u8> {
            std::fs::read(&self.0).unwrap()
        }

        fn open(&self) -> VhdBackend {
            VhdBackend::open_read_write(&self.0).unwrap()
        }

        fn error(&self) -> VhdError {
            match VhdBackend::open_read_write(&self.0) {
                Err(StorageError::Vhd(error)) => error,
                other => panic!("expected a VHD error, got {other:?}"),
            }
        }
    }

    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// 할당된 block이 없는 8 MiB dynamic VHD.
    fn empty_dynamic() -> Vec<u8> {
        let mut image = vec![0; EMPTY_LENGTH];
        image[..QEMU_FOOTER.len()].copy_from_slice(&QEMU_FOOTER);
        image[HEADER..HEADER + QEMU_HEADER.len()].copy_from_slice(&QEMU_HEADER);
        image[BAT..BAT + 512].fill(0xff);
        image[BAT + 512..][..QEMU_FOOTER.len()].copy_from_slice(&QEMU_FOOTER);
        image
    }

    /// block 1만 할당된 dynamic VHD. 내용은 모두 0x5a이고 bitmap은 `bitmap`으로 시작한다.
    fn dynamic_with_block_one(bitmap: &[u8]) -> Vec<u8> {
        let mut image = empty_dynamic();
        let footer = image.split_off(EMPTY_LENGTH - FOOTER_LENGTH);
        image[BAT + 4..BAT + 8].copy_from_slice(&4u32.to_be_bytes());
        image.extend_from_slice(bitmap);
        image.resize(EMPTY_LENGTH, 0);
        image.resize(EMPTY_LENGTH + DATA_BLOCK, 0x5a);
        image.extend_from_slice(&footer);
        image
    }

    fn fixed(data: &[u8]) -> Vec<u8> {
        let mut footer = [0; FOOTER_LENGTH];
        footer[..QEMU_FOOTER.len()].copy_from_slice(&QEMU_FOOTER);
        footer[16..24].fill(0xff);
        footer[48..56].copy_from_slice(&(data.len() as u64).to_be_bytes());
        footer[60..64].copy_from_slice(&2u32.to_be_bytes());
        seal(&mut footer, FOOTER_CHECKSUM_OFFSET);
        [data, &footer].concat()
    }

    fn seal(structure: &mut [u8], field: usize) {
        let value = checksum(structure, field);
        structure[field..field + 4].copy_from_slice(&value.to_be_bytes());
    }

    /// 앞뒤 footer를 함께 고치고 checksum을 맞춘다.
    fn edit_footers(image: &mut [u8], edit: impl Fn(&mut [u8])) {
        let tail = image.len() - FOOTER_LENGTH;
        for start in [0, tail] {
            let footer = &mut image[start..start + FOOTER_LENGTH];
            edit(footer);
            seal(footer, FOOTER_CHECKSUM_OFFSET);
        }
    }

    fn edit_header(image: &mut [u8], edit: impl Fn(&mut [u8])) {
        let header = &mut image[HEADER..HEADER + HEADER_LENGTH];
        edit(header);
        seal(header, HEADER_CHECKSUM_OFFSET);
    }

    fn read(backend: &mut VhdBackend, lba: u64, sectors: usize) -> Vec<u8> {
        let mut output = vec![0xee; sectors * 512];
        backend.read_blocks(lba, &mut output).unwrap();
        output
    }

    #[test]
    fn fixed_vhd_serves_the_data_and_keeps_the_footer() {
        let file = TestFile::new(&fixed(&[7; 4 * 512]));
        let footer = file.bytes()[4 * 512..].to_vec();
        let mut backend = file.open();
        assert_eq!(backend.format(), VhdFormat::Fixed);
        assert_eq!((backend.block_size(), backend.block_count()), (512, 4));
        backend.write_blocks(3, &[9; 512]).unwrap();
        backend.flush().unwrap();
        assert_eq!(read(&mut backend, 2, 2), [[7; 512], [9; 512]].concat());
        // footer는 disk의 일부가 아니다.
        assert_eq!(
            backend.write_blocks(4, &[1; 512]),
            Err(StorageError::OutOfRange)
        );
        drop(backend);
        let bytes = file.bytes();
        assert_eq!(bytes.len(), 5 * 512);
        assert_eq!(bytes[4 * 512..], footer);
    }

    #[test]
    fn unallocated_blocks_read_as_zero_without_growing_the_file() {
        let file = TestFile::new(&empty_dynamic());
        let mut backend = file.open();
        assert_eq!(backend.format(), VhdFormat::Dynamic);
        assert_eq!(backend.block_count(), DISK_SECTORS);
        assert_eq!(read(&mut backend, 0, 5000), vec![0; 5000 * 512]);
        assert_eq!(read(&mut backend, DISK_SECTORS - 1, 1), [0; 512]);
        drop(backend);
        assert_eq!(file.bytes(), empty_dynamic());
    }

    #[test]
    fn first_write_appends_a_block_with_the_expected_layout() {
        let file = TestFile::new(&empty_dynamic());
        let mut backend = file.open();
        // block 2의 sector 3.
        backend.write_blocks(2 * 4096 + 3, &[0xab; 512]).unwrap();
        drop(backend);

        // 이전 footer 자리(2048)에 bitmap이, 그 뒤에 data block과 footer가 온다.
        let mut expected = empty_dynamic();
        let footer = expected.split_off(2048);
        expected[BAT + 8..BAT + 12].copy_from_slice(&[0, 0, 0, 4]);
        expected.resize(2048 + 512, 0xff);
        expected.resize(2048 + 512 + DATA_BLOCK, 0);
        expected[2560 + 3 * 512..2560 + 4 * 512].fill(0xab);
        expected.extend_from_slice(&footer);
        assert!(file.bytes() == expected);
    }

    #[test]
    fn writes_across_blocks_survive_reopening() {
        let file = TestFile::new(&empty_dynamic());
        let data: Vec<u8> = (0..5000 * 512).map(|index| (index % 251) as u8).collect();
        let mut backend = file.open();
        backend.write_blocks(4000, &data).unwrap();
        backend.write_blocks(4095, &[1; 1024]).unwrap();
        backend.flush().unwrap();
        drop(backend);

        let mut expected = data;
        expected[95 * 512..97 * 512].fill(1);
        let mut backend = VhdBackend::open_read_only(&file.0).unwrap();
        assert!(read(&mut backend, 4000, 5000) == expected);
        assert_eq!(read(&mut backend, 3999, 1), [0; 512]);
        assert_eq!(read(&mut backend, 9000, 1), [0; 512]);
        // block 0, 1, 2만 할당된다.
        drop(backend);
        assert_eq!(
            file.bytes().len(),
            EMPTY_LENGTH + 3 * (DATA_BLOCK + FOOTER_LENGTH)
        );
    }

    #[test]
    fn sector_bitmap_hides_unwritten_sectors_and_is_updated_by_writes() {
        // sector 1과 8만 쓴 것으로 표시한다.
        let file = TestFile::new(&dynamic_with_block_one(&[0x40, 0x80]));
        let mut backend = file.open();
        let mut expected = vec![0; 10 * 512];
        expected[512..1024].fill(0x5a);
        expected[8 * 512..9 * 512].fill(0x5a);
        assert_eq!(read(&mut backend, 4096, 10), expected);

        // sector 6..10에 쓰면 그 bit만 켜진다.
        backend.write_blocks(4096 + 6, &[3; 4 * 512]).unwrap();
        expected[6 * 512..].fill(3);
        assert_eq!(read(&mut backend, 4096, 10), expected);
        drop(backend);
        let bytes = file.bytes();
        assert_eq!(bytes[2048..2052], [0x43, 0xc0, 0, 0]);
        assert_eq!(bytes.len(), dynamic_with_block_one(&[]).len());
        assert_eq!(read(&mut file.open(), 4096, 10), expected);
    }

    #[test]
    fn read_only_vhd_rejects_writes_and_flushes_without_error() {
        let file = TestFile::new(&empty_dynamic());
        let mut backend = VhdBackend::open_read_only(&file.0).unwrap();
        assert!(backend.read_only());
        assert_eq!(
            backend.write_blocks(0, &[1; 512]),
            Err(StorageError::ReadOnly)
        );
        backend.flush().unwrap();
        drop(backend);
        assert_eq!(file.bytes(), empty_dynamic());
    }

    #[test]
    fn misaligned_and_out_of_range_io_is_rejected() {
        let file = TestFile::new(&empty_dynamic());
        let mut backend = file.open();
        assert_eq!(
            backend.write_blocks(0, &[0; 100]),
            Err(StorageError::Misaligned)
        );
        assert_eq!(
            backend.write_blocks(DISK_SECTORS - 1, &[0; 1024]),
            Err(StorageError::OutOfRange)
        );
        assert_eq!(
            backend.read_blocks(u64::MAX, &mut [0; 512]),
            Err(StorageError::OutOfRange)
        );
    }

    #[cfg(windows)]
    #[test]
    fn writer_excludes_every_other_user_and_readers_share() {
        let file = TestFile::new(&empty_dynamic());
        let writer = file.open();
        assert_eq!(file.error(), VhdError::InUse);
        assert!(matches!(
            VhdBackend::open_read_only(&file.0),
            Err(StorageError::Vhd(VhdError::InUse))
        ));
        drop(writer);
        let _first = VhdBackend::open_read_only(&file.0).unwrap();
        let _second = VhdBackend::open_read_only(&file.0).unwrap();
        assert_eq!(file.error(), VhdError::InUse);
    }

    /// 이 backend를 쓰지 않는 프로그램도 열기 단계에서 바로 거부되어야 한다.
    #[cfg(windows)]
    #[test]
    fn other_programs_cannot_open_a_vhd_being_written() {
        let file = TestFile::new(&empty_dynamic());
        let writer = file.open();
        assert!(is_sharing_violation(&File::open(&file.0).unwrap_err()));
        drop(writer);

        let other = File::open(&file.0).unwrap();
        assert_eq!(file.error(), VhdError::InUse);
        drop(other);

        let _reader = VhdBackend::open_read_only(&file.0).unwrap();
        assert!(File::open(&file.0).is_ok());
        let error = OpenOptions::new().write(true).open(&file.0).unwrap_err();
        assert!(is_sharing_violation(&error));
    }

    #[test]
    fn damaged_trailing_footer_is_restored_only_for_writing() {
        let mut image = dynamic_with_block_one(&[0xff]);
        let tail = image.len() - FOOTER_LENGTH;
        image[tail] ^= 1;
        let file = TestFile::new(&image);
        let mut backend = VhdBackend::open_read_only(&file.0).unwrap();
        assert_eq!(read(&mut backend, 4096, 1), [0x5a; 512]);
        drop(backend);
        assert!(file.bytes() == image);

        let mut backend = file.open();
        assert_eq!(read(&mut backend, 4096, 1), [0x5a; 512]);
        backend.write_blocks(0, &[1; 512]).unwrap();
        drop(backend);
        let bytes = file.bytes();
        assert_eq!(bytes[bytes.len() - FOOTER_LENGTH..], bytes[..FOOTER_LENGTH]);
        let mut backend = file.open();
        assert_eq!(read(&mut backend, 0, 2), [[1; 512], [0; 512]].concat());
        assert_eq!(read(&mut backend, 4096, 1), [0x5a; 512]);
    }

    #[test]
    fn files_that_are_not_supported_vhds_are_rejected() {
        for length in [0, 511, 512, 4096] {
            assert_eq!(
                TestFile::new(&vec![0; length]).error(),
                VhdError::InvalidFooter
            );
        }
        let mut vhdx = vec![0; 4096];
        vhdx[..8].copy_from_slice(b"vhdxfile");
        assert_eq!(TestFile::new(&vhdx).error(), VhdError::Vhdx);

        // 끝의 footer가 깨진 fixed disk는 첫 sector가 footer처럼 보여도 열지 않는다.
        let mut nested = fixed(&fixed(&[]));
        let tail = nested.len() - 1;
        nested[tail] ^= 1;
        assert_eq!(TestFile::new(&nested).error(), VhdError::InvalidFooter);

        type Edit = fn(&mut [u8]);
        let cases: [(Edit, VhdError); 6] = [
            (|f| f[63] = 4, VhdError::Differencing),
            (|f| f[63] = 9, VhdError::UnsupportedDiskType(9)),
            (|f| f[13] = 2, VhdError::UnsupportedVersion(0x0002_0000)),
            (|f| f[48..56].fill(0), VhdError::InvalidSize),
            (|f| f[55] = 1, VhdError::InvalidSize),
            (
                |f| f[48..56].copy_from_slice(&(u64::MAX - 511).to_be_bytes()),
                VhdError::BlockAllocationTableTooLarge,
            ),
        ];
        for (edit, expected) in cases {
            let mut image = empty_dynamic();
            edit_footers(&mut image, edit);
            assert_eq!(TestFile::new(&image).error(), expected);
        }

        // 파일보다 큰 fixed disk.
        let mut truncated = fixed(&[0; 4 * 512]);
        truncated.drain(..512);
        assert_eq!(TestFile::new(&truncated).error(), VhdError::InvalidSize);
    }

    #[test]
    fn damaged_dynamic_metadata_is_rejected() {
        let mut image = empty_dynamic();
        image[HEADER + 100] ^= 1;
        assert_eq!(TestFile::new(&image).error(), VhdError::InvalidHeader);

        for offset in [0, 1024, 4096, u64::MAX] {
            let mut image = empty_dynamic();
            edit_footers(&mut image, |f| {
                f[16..24].copy_from_slice(&offset.to_be_bytes())
            });
            assert_eq!(TestFile::new(&image).error(), VhdError::InvalidHeader);
        }

        type Edit = fn(&mut [u8]);
        let headers: [Edit; 7] = [
            // BAT가 footer 사본, header, 파일 끝과 겹치거나 주소가 넘친다.
            |h| h[16..24].copy_from_slice(&0u64.to_be_bytes()),
            |h| h[16..24].copy_from_slice(&1024u64.to_be_bytes()),
            |h| h[16..24].copy_from_slice(&2047u64.to_be_bytes()),
            |h| h[16..24].fill(0xff),
            // disk 크기보다 적은 항목, 파일보다 큰 BAT.
            |h| h[28..32].copy_from_slice(&3u32.to_be_bytes()),
            |h| h[28..32].fill(0xff),
            // 2의 거듭제곱이 아닌 block size.
            |h| h[32..36].copy_from_slice(&0x0030_0000u32.to_be_bytes()),
        ];
        for edit in headers {
            let mut image = empty_dynamic();
            edit_header(&mut image, edit);
            assert_eq!(TestFile::new(&image).error(), VhdError::InvalidHeader);
        }

        // (BAT index, sector): footer 사본, header, BAT, 다른 block, 파일 끝 너머.
        for (index, sector) in [(1, 0), (1, 2), (1, 3), (0, 4), (0, 5), (1, 5), (1, 1 << 31)] {
            let mut image = dynamic_with_block_one(&[0xff]);
            image[BAT + index * 4..][..4].copy_from_slice(&u32::to_be_bytes(sector));
            assert_eq!(
                TestFile::new(&image).error(),
                VhdError::InvalidBlockAllocationTable,
                "BAT[{index}] = {sector}"
            );
        }
    }
}
