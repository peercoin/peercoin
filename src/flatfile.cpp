// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <algorithm>
#include <cerrno>
#include <ios>
#include <list>
#include <stdexcept>
#include <string.h>

#ifndef WIN32
#include <unistd.h>
#endif

#include <flatfile.h>
#include <logging.h>
#include <sync.h>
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

size_t FlatFileHandle::ReadAt(char* buf, size_t size, uint64_t offset) const
{
#ifdef WIN32
    // The handle has a single owner here, see OpenShared()
    if (_fseeki64(m_file, offset, SEEK_SET)) return 0;
    return fread(buf, 1, size, m_file);
#else
    size_t done = 0;
    while (done < size) {
        ssize_t n = pread(fileno(m_file), buf + done, size - done, offset + done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        done += n;
    }
    return done;
#endif
}

std::shared_ptr<const FlatFileHandle> FlatFileSeq::OpenShared(const FlatFilePos& pos) const
{
    if (pos.IsNull()) {
        return nullptr;
    }
#ifndef WIN32
    struct Entry {
        fs::path dir;
        std::string prefix;
        int file_no;
        std::shared_ptr<const FlatFileHandle> handle;
    };
    static const size_t MAX_OPEN = 16;
    static Mutex cs_open;
    static std::list<Entry> open_files; // most recently used first

    LOCK(cs_open);
    for (auto it = open_files.begin(); it != open_files.end(); ++it) {
        if (it->file_no == pos.nFile && it->prefix == m_prefix && it->dir.native() == m_dir.native()) {
            open_files.splice(open_files.begin(), open_files, it);
            return it->handle;
        }
    }
#endif
    fs::path path = FileName(pos);
    FILE* file = fsbridge::fopen(path, "rb");
    if (!file) {
        LogPrintf("Unable to open file %s\n", path.string());
        return nullptr;
    }
    auto handle = std::make_shared<const FlatFileHandle>(file);
#ifndef WIN32
    open_files.push_front(Entry{m_dir, m_prefix, pos.nFile, handle});
    if (open_files.size() > MAX_OPEN) {
        open_files.pop_back(); // closed when its last reader ends
    }
#endif
    return handle;
}

void FlatFileReader::read(char* dst, size_t size)
{
    if (!m_handle) {
        throw std::ios_base::failure("FlatFileReader::read: file handle is nullptr");
    }
    while (size > 0) {
        if (m_pos < m_buf_pos || m_pos >= m_buf_pos + m_buf_len) {
            m_buf_pos = m_pos;
            m_buf_len = m_handle->ReadAt(m_buf, sizeof(m_buf), m_pos);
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
