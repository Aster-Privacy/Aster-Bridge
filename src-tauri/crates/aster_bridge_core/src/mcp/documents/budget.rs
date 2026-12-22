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
use std::time::{Duration, Instant};

use super::Problem;

pub(in super::super) const LONGEST_CALL: Duration = Duration::from_secs(25);
const MOST_DOCUMENTS: usize = 10;

pub(in super::super) struct Budget {
    deadline: Instant,
    documents_left: usize,
}

impl Budget {
    pub(in super::super) fn within(longest: Duration) -> Self {
        Self { deadline: Instant::now() + longest, documents_left: MOST_DOCUMENTS }
    }

    pub(in super::super) fn left(&self) -> Result<Duration, Problem> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Problem::OutOfTime);
        }
        Ok(left)
    }

    pub(super) fn begin_document(&mut self) -> Result<(), Problem> {
        self.left()?;
        self.documents_left = self.documents_left.checked_sub(1).ok_or(Problem::Failed)?;
        Ok(())
    }
}
