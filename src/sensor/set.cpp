#include "../../Include/set.h"

setDiff compareSet(const std::unordered_set<DWORD> &previous_pids,
                   const std::unordered_set<DWORD> &current_pids)
{
    setDiff result;

    for (DWORD pid : current_pids)
    {
        if (previous_pids.count(pid) == 0)
        {
            result.new_pids.insert(pid);
        }
    }
    for (DWORD pid : previous_pids)
    {
        if (current_pids.count(pid) == 0)
        {
            result.terminated_pids.insert(pid);
        }
    }
    return result;
}