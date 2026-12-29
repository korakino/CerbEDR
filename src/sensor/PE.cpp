#include "../../Include/PE.h"
#include <cmath>

// Convert a Relative Virtual Address (memory) to a raw file offset (disk)
static DWORD rva_to_offset(DWORD rva, IMAGE_SECTION_HEADER *sections, WORD numSections)
{
    for (WORD i = 0; i < numSections; i++)
    {
        DWORD sectionStart = sections[i].VirtualAddress;
        DWORD sectionEnd = sectionStart + sections[i].Misc.VirtualSize;

        if (rva >= sectionStart && rva < sectionEnd)
        {
            return sections[i].PointerToRawData + (rva - sectionStart);
        }
    }
    return 0;
}

PEInfo analyze_pe(const std::string &path)
{
    PEInfo result;

    // Open at the end (ate) just to grab the file size right away
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file.is_open())
        return result;

    std::streamsize size = file.tellg();
    if (size < static_cast<std::streamsize>(sizeof(IMAGE_DOS_HEADER)))
        return result;

    // Rewind and read the whole binary into memory
    file.seekg(0, std::ios::beg);
    std::vector<BYTE> buffer(size);
    if (!file.read(reinterpret_cast<char *>(buffer.data()), size))
        return result;

    // Check DOS header ("MZ")
    auto *dos = reinterpret_cast<IMAGE_DOS_HEADER *>(buffer.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return result;

    // Make sure NT headers fit inside the file before casting
    if (dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > buffer.size())
        return result;

    // Check NT header ("PE\0\0") and make sure it's 64-bit
    auto *nt = reinterpret_cast<IMAGE_NT_HEADERS64 *>(buffer.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return result;

    result.is_valid_pe = true;
    IMAGE_SECTION_HEADER *sections = IMAGE_FIRST_SECTION(nt);
    WORD numSections = nt->FileHeader.NumberOfSections;

    // Parse IAT if the binary has an import directory
    DWORD importRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (importRva != 0)
    {
        DWORD importOffset = rva_to_offset(importRva, sections, numSections);
        if (importOffset != 0 && importOffset < buffer.size())
        {
            auto *importDesc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR *>(buffer.data() + importOffset);
            while (importDesc->Name != 0)
            {
                // Always convert RVAs to file offsets before touching buffer.data()
                DWORD nameOffset = rva_to_offset(importDesc->Name, sections, numSections);
                if (nameOffset == 0 || nameOffset >= buffer.size())
                    break;

                std::string dllName = reinterpret_cast<char *>(buffer.data() + nameOffset);

                // OriginalFirstThunk (INT) is preferred, fall back to FirstThunk (IAT)
                DWORD thunkRva = importDesc->OriginalFirstThunk ? importDesc->OriginalFirstThunk : importDesc->FirstThunk;
                DWORD thunkOffset = rva_to_offset(thunkRva, sections, numSections);
                if (thunkOffset == 0 || thunkOffset >= buffer.size())
                {
                    ++importDesc;
                    continue;
                }

                auto *thunk = reinterpret_cast<IMAGE_THUNK_DATA64 *>(buffer.data() + thunkOffset);
                while (thunk->u1.AddressOfData != 0)
                {
                    // Skip functions imported by ordinal (high bit set)
                    if (!(thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64))
                    {
                        DWORD funcOffset = rva_to_offset(static_cast<DWORD>(thunk->u1.AddressOfData), sections, numSections);
                        if (funcOffset != 0 && funcOffset < buffer.size())
                        {
                            auto *func = reinterpret_cast<IMAGE_IMPORT_BY_NAME *>(buffer.data() + funcOffset);
                            result.imports[dllName].push_back(reinterpret_cast<char *>(func->Name));
                        }
                    }
                    ++thunk;
                }

                ++importDesc;
            }
        }
    }

    // Shannon entropy (0.0 to 8.0): > 7.2 usually means packed or encrypted
    size_t counts[256] = {0};
    for (BYTE b : buffer)
    {
        counts[b]++;
    }

    double entropy = 0.0;
    for (int i = 0; i < 256; ++i)
    {
        if (counts[i] > 0)
        {
            double p = static_cast<double>(counts[i]) / buffer.size();
            entropy -= p * std::log2(p);
        }
    }
    result.entropy = entropy;

    return result;
}