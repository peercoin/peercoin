// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_FLATFILE_H
#define BITCOIN_FLATFILE_H

#include <memory>
#include <string>
#include <utility>

#include <fs.h>
#include <serialize.h>

struct FlatFilePos
{
    int nFile;
    unsigned int nPos;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(VARINT(nFile, VarIntMode::NONNEGATIVE_SIGNED));
        READWRITE(VARINT(nPos));
    }

    FlatFilePos() : nFile(-1), nPos(0) {}

    FlatFilePos(int nFileIn, unsigned int nPosIn) :
        nFile(nFileIn),
        nPos(nPosIn)
    {}

    friend bool operator==(const FlatFilePos &a, const FlatFilePos &b) {
        return (a.nFile == b.nFile && a.nPos == b.nPos);
    }

    friend bool operator!=(const FlatFilePos &a, const FlatFilePos &b) {
        return !(a == b);
    }

    void SetNull() { nFile = -1; nPos = 0; }
    bool IsNull() const { return (nFile == -1); }

    std::string ToString() const;
};

/**
 * emercoin: read-only file, which stays open and is shared by all readers.
 * It has no position and no buffer: they belong to FlatFileReader.
 */
class FlatFileHandle
{
private:
    FILE* const m_file;

public:
    explicit FlatFileHandle(FILE* file) : m_file(file) {}
    ~FlatFileHandle() { fclose(m_file); }
    FlatFileHandle(const FlatFileHandle&) = delete;
    FlatFileHandle& operator=(const FlatFileHandle&) = delete;

    /** Read up to size bytes from offset. Returns the quantity read; less than size at EOF or error. */
    size_t ReadAt(char* buf, size_t size, uint64_t offset) const;
};

/**
 * FlatFileSeq represents a sequence of numbered files storing raw data. This class facilitates
 * access to and efficient management of these files.
 */
class FlatFileSeq
{
private:
    const fs::path m_dir;
    const char* const m_prefix;
    const size_t m_chunk_size;

public:
    /**
     * Constructor
     *
     * @param dir The base directory that all files live in.
     * @param prefix A short prefix given to all file names.
     * @param chunk_size Disk space is pre-allocated in multiples of this amount.
     */
    FlatFileSeq(fs::path dir, const char* prefix, size_t chunk_size);

    /** Get the name of the file at the given position. */
    fs::path FileName(const FlatFilePos& pos) const;

    /** Open a handle to the file at the given position. */
    FILE* Open(const FlatFilePos& pos, bool read_only = false);

    /**
     * emercoin: get a shared read-only handle to the file, nullptr on error.
     * The last used files stay open, so there is no open/close per each small read.
     * Windows can't delete an open file, so there each call opens the file again.
     */
    std::shared_ptr<const FlatFileHandle> OpenShared(const FlatFilePos& pos) const;

    /**
     * Allocate additional space in a file after the given starting position. The amount allocated
     * will be the minimum multiple of the sequence chunk size greater than add_size.
     *
     * @param[in] pos The starting position that bytes will be allocated after.
     * @param[in] add_size The minimum number of bytes to be allocated.
     * @param[out] out_of_space Whether the allocation failed due to insufficient disk space.
     * @return The number of bytes successfully allocated.
     */
    size_t Allocate(const FlatFilePos& pos, size_t add_size, bool& out_of_space);

    /**
     * Commit a file to disk, and optionally truncate off extra pre-allocated bytes if final.
     *
     * @param[in] pos The first unwritten position in the file to be flushed.
     * @param[in] finalize True if no more data will be written to this file.
     * @return true on success, false on failure.
     */
    bool Flush(const FlatFilePos& pos, bool finalize = false);
};

/**
 * emercoin: input stream over a shared FlatFileHandle, with its own position and buffer.
 * The buffer lives as long as the reader, so data appended to the file is never missed.
 */
class FlatFileReader
{
private:
    const std::shared_ptr<const FlatFileHandle> m_handle;
    const int m_type;
    const int m_version;
    uint64_t m_pos;         // file offset of the next byte to read
    uint64_t m_buf_pos = 0; // file offset of m_buf[0]
    size_t m_buf_len = 0;
    char m_buf[4096];       // header and usual tx fit into a single read

public:
    FlatFileReader(std::shared_ptr<const FlatFileHandle> handle, uint64_t pos, int type, int version) :
        m_handle(std::move(handle)), m_type(type), m_version(version), m_pos(pos) {}
    FlatFileReader(const FlatFileReader&) = delete;
    FlatFileReader& operator=(const FlatFileReader&) = delete;

    bool IsNull() const { return m_handle == nullptr; }
    int GetType() const { return m_type; }
    int GetVersion() const { return m_version; }

    /** Skip bytes; nothing is read from disk. */
    void ignore(size_t size) { m_pos += size; }

    /** Throws std::ios_base::failure, if can't read all size bytes. */
    void read(char* dst, size_t size);

    template <typename T>
    FlatFileReader& operator>>(T&& obj)
    {
        ::Unserialize(*this, obj);
        return *this;
    }
};

#endif // BITCOIN_FLATFILE_H
