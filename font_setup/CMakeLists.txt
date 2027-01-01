# font_setup.exe
add_executable(font_setup WIN32 font_setup.cpp font_setup_res.rc)
target_link_libraries(font_setup shlwapi)
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set_target_properties(font_setup PROPERTIES OUTPUT_NAME font_setup64)
else()
    set_target_properties(font_setup PROPERTIES OUTPUT_NAME font_setup32)
endif()
