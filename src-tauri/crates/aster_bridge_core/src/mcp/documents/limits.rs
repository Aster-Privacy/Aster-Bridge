//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
#[cfg(unix)]
pub(super) use unix::{apply, is_over_memory};
#[cfg(windows)]
pub(super) use windows::{apply, is_over_memory};

const MOST_MEMORY: usize = 512 << 20;

#[cfg(unix)]
mod unix {
    use super::MOST_MEMORY;

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    type Resource = libc::__rlimit_resource_t;
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    type Resource = libc::c_int;

    const MOST_CPU_SECONDS: libc::rlim_t = 15;
    const FIRST_EXTRA_FILE: libc::c_int = 3;
    const MOST_OPEN_FILES: libc::c_int = 4096;

    fn limit(resource: Resource, most: libc::rlim_t) -> bool {
        let limit = libc::rlimit { rlim_cur: most, rlim_max: most };
        unsafe { libc::setrlimit(resource, &limit) == 0 }
    }

    fn close_other_files() {
        for file in FIRST_EXTRA_FILE..MOST_OPEN_FILES {
            let mut about: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(file, &mut about) } != 0 {
                continue;
            }
            if matches!(about.st_mode & libc::S_IFMT, libc::S_IFREG | libc::S_IFIFO | libc::S_IFSOCK) {
                unsafe { libc::close(file) };
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn limit_memory() -> bool {
        let Ok(sizes) = std::fs::read_to_string("/proc/self/statm") else {
            return false;
        };
        let pages = sizes.split(' ').next().and_then(|size| size.parse::<libc::rlim_t>().ok());
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let (Some(pages), Ok(page_size)) = (pages, libc::rlim_t::try_from(page_size)) else {
            return false;
        };
        limit(libc::RLIMIT_AS, pages * page_size + MOST_MEMORY as libc::rlim_t)
    }

    #[cfg(target_os = "linux")]
    fn close_off() -> bool {
        unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                && libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn limit_memory() -> bool {
        true
    }

    #[cfg(not(target_os = "linux"))]
    fn close_off() -> bool {
        true
    }

    pub(in super::super) fn apply() -> bool {
        close_other_files();
        limit_memory()
            && close_off()
            && limit(libc::RLIMIT_CORE, 0)
            && limit(libc::RLIMIT_FSIZE, 0)
            && limit(libc::RLIMIT_CPU, MOST_CPU_SECONDS)
            && limit(libc::RLIMIT_NPROC, 0)
            && limit(libc::RLIMIT_NOFILE, 0)
    }

    #[cfg(target_os = "linux")]
    pub(in super::super) fn is_over_memory() -> bool {
        false
    }

    #[cfg(not(target_os = "linux"))]
    pub(in super::super) fn is_over_memory() -> bool {
        let mut used: libc::rusage = unsafe { std::mem::zeroed() };
        let is_known = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut used) } == 0;
        !is_known || usize::try_from(used.ru_maxrss).map_or(true, |used| used > MOST_MEMORY)
    }
}

#[cfg(windows)]
mod windows {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    use super::MOST_MEMORY;

    pub(in super::super) fn apply() -> bool {
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        limits.ProcessMemoryLimit = MOST_MEMORY;
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            !job.is_null()
                && SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    std::ptr::from_ref(&limits).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ) != 0
                && AssignProcessToJobObject(job, GetCurrentProcess()) != 0
        }
    }

    pub(in super::super) fn is_over_memory() -> bool {
        false
    }
}
