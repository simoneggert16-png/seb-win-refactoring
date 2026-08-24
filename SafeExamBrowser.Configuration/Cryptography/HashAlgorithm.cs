/*
 * Copyright (c) 2026 ETH Zürich, IT Services
 * 
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using SafeExamBrowser.Configuration.Contracts.Cryptography;

namespace SafeExamBrowser.Configuration.Cryptography
{
	public class HashAlgorithm : IHashAlgorithm
	{
		private const int HASH_SIZE = 32; // 256 bits
		private const int ITERATIONS = 100_000;
		private const int SALT_SIZE = 16; // 128 bits

		public string GenerateHashFor(string password)
		{
			// Security fix (CWE-916): Use PBKDF2 with random salt and high iteration count
			// instead of raw SHA256. This prevents rainbow table attacks and slows brute-force.
			var salt = new byte[SALT_SIZE];

			using (var rng = RandomNumberGenerator.Create())
			{
				rng.GetBytes(salt);
			}

			using (var pbkdf2 = new Rfc2898DeriveBytes(password, salt, ITERATIONS, HashAlgorithmName.SHA256))
			{
				var hash = pbkdf2.GetBytes(HASH_SIZE);
				var saltString = String.Join(String.Empty, salt.Select(b => b.ToString("x2")));
				var hashString = String.Join(String.Empty, hash.Select(b => b.ToString("x2")));

				return $"{saltString}{hashString}";
			}
		}
	}
}
