// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <algorithm>
#include <cerrno>
#include <ios>
#include <stdexcept>
#include <string.h>

#ifndef WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

#include <compat.h>
#include <flatfile.h>
#include <logging.h>
#include <tinyformat.h>
#include <util/system.h>

FlatFileSeq::FlatFileSeq(fs::path dir, const char* prefix, size_t chunk_size) :
    m_dir(std::move(dir)),
    m_prefix(prefix),
    m_chunk_size(chunk_size)
{
    if (chunk_size == 0) {
        throw std::invalid_argument("chunk_size must be positive");
    }
}

std::string FlatFilePos::ToString() const
{
    return strprintf("FlatFilePos(nFile=%i, nPos=%i)", nFile, nPos);
}

fs::path FlatFileSeq::FileName(const FlatFilePos& pos) const
{
    return m_dir / strprintf("%s%05u.dat", m_prefix, pos.nFile);
}

FILE* FlatFileSeq::Open(const FlatFilePos& pos, bool read_only)
{
    if (pos.IsNull()) {
        return nullptr;
    }
    fs::path path = FileName(pos);
    FILE* file = fsbridge::fopen(path, read_only ? "rb": "rb+");
    if (!file && !read_only) {
        // emercoin: check directories only for a new file, not on each open
        fs::create_directories(path.parent_path());
        file = fsbridge::fopen(path, "wb+");
    }
    if (!file) {
        LogPrintf("Unable to open file %s\n", path.string());
        return nullptr;
    }
    if (pos.nPos && fseek(file, pos.nPos, SEEK_SET)) {
        LogPrintf("Unable to seek to position %u of %s\n", pos.nPos, path.string());
        fclose(file);
        return nullptr;
    }
    return file;
}

// emercoin: system calls for read-only files. Returns -1 on error.
static int32_t OpenToRead(const fs::path& path)
{
#ifdef WIN32
    // Like in fopen(), others may write the file; the node truncates it while it is open here
    HANDLE h = CreateFileW(path.wstring().c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    return (int32_t)(intptr_t)h; // INVALID_HANDLE_VALUE is -1
#else
    return open(path.string().c_str(), O_RDONLY | O_CLOEXEC);
#endif
}

static void CloseToRead(int32_t fd)
{
#ifdef WIN32
    CloseHandle((HANDLE)(intptr_t)fd);
#else
    close(fd);
#endif
}

size_t FlatFileHandle::ReadAt(char* buf, size_t size, uint64_t offset) const
{
    // The position in the file is not used, since the file is shared by threads
    size_t done = 0;
    while (done < size) {
#ifdef WIN32
        OVERLAPPED ov = {};
        ov.Offset = (DWORD)(offset + done);
        ov.OffsetHigh = (DWORD)((offset + done) >> 32);
        DWORD n = 0;
        if (!ReadFile((HANDLE)(intptr_t)m_fd, buf + done, (DWORD)(size - done), &n, &ov) || n == 0) break;
#else
        ssize_t n = pread(m_fd, buf + done, size - done, offset + done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
#endif
        done += n;
    }
    return done;
}

FlatFileHandle::~FlatFileHandle()
{
    if (m_slot) {
        // Nobody replaces the file in the slot, until links is 0
        FlatFileSlot cur = m_slot->load(), next;
        do {
            next = cur;
            next.links--;
        } while (!m_slot->compare_exchange_weak(cur, next));
    } else if (m_fd != -1) {
        CloseToRead(m_fd);
    }
}

FlatFileCache::FlatFileCache(FlatFileSeq (*seq)()) : m_seq(seq)
{
    for (auto& slot : m_slots) slot.store(FlatFileSlot{0, 0, 0});
}

FlatFileHandle FlatFileCache::Open(const FlatFilePos& pos)
{
    if (pos.IsNull()) {
        return FlatFileHandle();
    }
    const uint32_t file = pos.nFile;
    std::atomic<FlatFileSlot>& slot = m_slots[file % SLOTS];

    FlatFileSlot cur = slot.load();
    while (cur.fd && cur.file == file) {
        FlatFileSlot next = cur;
        next.links++;
        if (slot.compare_exchange_weak(cur, next)) return FlatFileHandle(cur.fd, &slot);
    }

    const fs::path path = m_seq().FileName(pos);
    const int32_t fd = OpenToRead(path);
    if (fd == -1) {
        LogPrintf("Unable to open file %s\n", path.string());
        return FlatFileHandle();
    }
    cur = slot.load(); // open() is slow, the slot may have changed
    const FlatFileSlot next{fd, file, 1};
    // fd is 0, if the node was started with closed stdin; such a file is not cached
    if (cur.links == 0 && fd != 0 && next.file == file && slot.compare_exchange_strong(cur, next)) {
        if (cur.fd) CloseToRead(cur.fd);
        return FlatFileHandle(fd, &slot);
    }
    return FlatFileHandle(fd); // the slot is in use, or another thread was faster
}

void FlatFileCache::CloseUnused()
{
    for (auto& slot : m_slots) {
        FlatFileSlot cur = slot.load();
        if (cur.fd && cur.links == 0 && slot.compare_exchange_strong(cur, FlatFileSlot{0, 0, 0})) {
            CloseToRead(cur.fd);
        }
    }
}

void FlatFileReader::read(char* dst, size_t size)
{
    if (m_handle.IsNull()) {
        throw std::ios_base::failure("FlatFileReader::read: no file");
    }
    while (size > 0) {
        if (m_pos < m_buf_pos || m_pos >= m_buf_pos + m_buf_len) {
            m_buf_pos = m_pos;
            m_buf_len = m_handle.ReadAt(m_buf, sizeof(m_buf), m_pos);
            if (m_buf_len == 0) {
                throw std::ios_base::failure("FlatFileReader::read: end of file or read error");
            }
        }
        const size_t from = m_pos - m_buf_pos;
        const size_t n = std::min(size, m_buf_len - from);
        memcpy(dst, m_buf + from, n);
        dst += n;
        size -= n;
        m_pos += n;
    }
}

size_t FlatFileSeq::Allocate(const FlatFilePos& pos, size_t add_size, bool& out_of_space)
{
    out_of_space = false;

    unsigned int n_old_chunks = (pos.nPos + m_chunk_size - 1) / m_chunk_size;
    unsigned int n_new_chunks = (pos.nPos + add_size + m_chunk_size - 1) / m_chunk_size;
    if (n_new_chunks > n_old_chunks) {
        size_t old_size = pos.nPos;
        size_t new_size = n_new_chunks * m_chunk_size;
        size_t inc_size = new_size - old_size;

        if (CheckDiskSpace(m_dir, inc_size)) {
            FILE *file = Open(pos);
            if (file) {
                LogPrintf("Pre-allocating up to position 0x%x in %s%05u.dat\n", new_size, m_prefix, pos.nFile);
                AllocateFileRange(file, pos.nPos, inc_size);
                fclose(file);
                return inc_size;
            }
        } else {
            out_of_space = true;
        }
    }
    return 0;
}

bool FlatFileSeq::Flush(const FlatFilePos& pos, bool finalize)
{
    FILE* file = Open(FlatFilePos(pos.nFile, 0)); // Avoid fseek to nPos
    if (!file) {
        return error("%s: failed to open file %d", __func__, pos.nFile);
    }
    if (finalize && !TruncateFile(file, pos.nPos)) {
        fclose(file);
        return error("%s: failed to truncate file %d", __func__, pos.nFile);
    }
    if (!FileCommit(file)) {
        fclose(file);
        return error("%s: failed to commit file %d", __func__, pos.nFile);
    }

    fclose(file);
    return true;
}
