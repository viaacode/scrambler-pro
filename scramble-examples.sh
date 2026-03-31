### Helper script to scramble the meemoo knowledge graph examples folder

# Remove target folder
rm -rf $2

# Copy the entire folder
cp -r $1 $2

# Scramble all json files in the folder
find $2 -type f -iname "*.json" -exec python scrambler.py "{}" "{}" --config config-mediahaven.json --report "{}.report.json" --patch diff \;
#find $2 -type f -iname "*.json" -exec python scrambler.py "{}" "{}" --config config-mediahaven.json \; # For production

# Scramble all xml files in the folder
find $2 -type f -iname "*.xml" -exec python scrambler.py "{}" "{}" --config config-premis.json --report "{}.report.json" --patch diff \;