#ifndef SET
#define SET

#include "sensor.h"

typedef struct setdiff{

    std::unordered_set<DWORD> new_pids;
    std::unordered_set<DWORD> terminated_pids;
} setDiff;


//return changes between 2 snapshots'pids 
setDiff compareSet(const std::unordered_set<DWORD> &previous_pids,
                   const std::unordered_set<DWORD> &current_pids);



#endif SET